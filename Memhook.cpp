// ============== 完整的Memhook实现 ==============
// 支持: malloc/free/calloc/realloc/new/delete/mmap/munmap/mremap

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <pthread.h>
#include <execinfo.h>
#include <time.h>
#include <sys/mman.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/syscall.h>
#include <stdarg.h>
#include <new>
#include <fcntl.h>

// ============== 配置 ==============

#define MAX_RECORDS 100000
#define BACKTRACE_SIZE 16
#define ENABLE_BACKTRACE 1
#define ENABLE_STATS 1

#ifdef __GNUC__
    #define CONSTRUCTOR __attribute__((constructor, used))
    #define DESTRUCTOR __attribute__((destructor))
#else
    #define CONSTRUCTOR
    #define DESTRUCTOR
#endif

extern "C" void *__libc_calloc(size_t nmemb, size_t size);

// ============== 内存操作类型 ==============

typedef enum {
    OP_MALLOC = 1,
    OP_FREE = 2,
    OP_CALLOC = 3,
    OP_REALLOC = 4,
    OP_NEW = 5,
    OP_DELETE = 6,
    OP_MMAP = 7,
    OP_MUNMAP = 8,
    OP_MREMAP = 9,
} MemoryOpType;

// ============== 数据结构 ==============

typedef struct {
    void* ptr;
    size_t size;
    time_t alloc_time;
    MemoryOpType op_type;
    void* backtrace[BACKTRACE_SIZE];
    int backtrace_size;
    int thread_id;
} AllocationRecord;

typedef struct {
    // malloc/free 统计
    size_t malloc_total;
    size_t malloc_count;
    size_t free_total;
    size_t free_count;

    // calloc/realloc 统计
    size_t calloc_total;
    size_t calloc_count;
    size_t realloc_total;
    size_t realloc_count;

    // new/delete 统计
    size_t new_total;
    size_t new_count;
    size_t delete_total;
    size_t delete_count;

    // mmap/munmap 统计
    size_t mmap_total;
    size_t mmap_count;
    size_t munmap_total;
    size_t munmap_count;

    // mremap 统计
    size_t mremap_total;
    size_t mremap_count;

    // 综合统计
    size_t total_allocated;
    size_t total_freed;
    size_t peak_usage;
    size_t current_usage;
    size_t active_allocations;
} MemoryStats;

// ============== 日志控制 ==============
typedef enum {
    LOG_DEBUG,
    LOG_INFO,
    LOG_WARNING,
    LOG_ERROR,
    LOG_ALL
} LogLevel;

// ============== 全局变量 ==============

// ===== 输出控制 =====
static int output_fd = STDERR_FILENO;  // 默认输出到stderr
static LogLevel default_loglevel = LOG_INFO;
static int timer_interval = 30; // 秒s
static pthread_t timer_thread;
static volatile int timer_running = 0;

static pthread_mutex_t hook_lock = PTHREAD_MUTEX_INITIALIZER;
static __thread int in_hook = 0;

// C函数指针
static void* (*original_malloc)(size_t) = NULL;
static void* (*original_calloc)(size_t, size_t) = NULL;
static void* (*original_realloc)(void*, size_t) = NULL;
static void (*original_free)(void*) = NULL;

// C++ 函数指针
static void* (*original_new)(size_t) = NULL;
static void* (*original_new_array)(size_t) = NULL;
static void (*original_delete)(void*) = NULL;
static void (*original_delete_array)(void*) = NULL;
static void* (*original_new_nothrow)(size_t, std::nothrow_t const&) = NULL;
static void* (*original_new_array_nothrow)(size_t, std::nothrow_t const&) = NULL;
static void (*original_delete_nothrow)(void*, std::nothrow_t const&) = NULL;
static void (*original_delete_array_nothrow)(void*, std::nothrow_t const&) = NULL;

// mmap 函数指针
static void* (*original_mmap)(void*, size_t, int, int, int, off_t) = NULL;
static int (*original_munmap)(void*, size_t) = NULL;
static void* (*original_mremap)(void*, size_t, size_t, int, ...) = NULL;

// 记录和统计
static AllocationRecord records[MAX_RECORDS];
static int record_count = 0;
static MemoryStats stats = {0};
static int memhook_initialized = 0;

static void print_memory_stats(void);
static void print_memory_leaks(void);


// ============== 初始化辅助函数 =====================
static void safe_log(const char *s)
{
    write(output_fd, s, strlen(s));
}

static void safe_log_level_fmt(LogLevel level, const char *fmt, ...)
{
    if (level < default_loglevel)
    {
        return;
    }

    char buffer[256];
    va_list args;
    va_start(args, fmt);
    int len = vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);
    if (len > 0)
    {
        write(output_fd, buffer, len);
    }
}

static void safe_time_translate(time_t time, char* buffer, size_t size)
{
    struct tm tm_safe;
    // localtime_r：输出到你自己栈上的tm，无全局堆分配
    localtime_r(&time, &tm_safe);
    // strftime：写入栈数组，全程不malloc
    strftime(buffer, size, "%Y-%m-%d %H:%M:%S", &tm_safe);
}

static void* try_dlsym(const char* symbol)
{
    void* ptr = dlsym(RTLD_NEXT, symbol);
    if (ptr)
    {
        safe_log_level_fmt(LOG_INFO, "[INIT] Found %s at %p\n", symbol, ptr);
    }
    else
    {
        safe_log_level_fmt(LOG_WARNING, "[INIT] Not found: %s\n", symbol);
    }
    return ptr;
}

static void init_output(void)
{
    const char* output_path = getenv("MEMHOOK_OUTPUT");
    
    if (!output_path)
    {
        return;
    }

    // 特殊值：stderr, stdout
    if (strcmp(output_path, "stderr") == 0)
    {
        output_fd = STDERR_FILENO;
    } 
    else if (strcmp(output_path, "stdout") == 0)
    {
        output_fd = STDOUT_FILENO;
    }
    else
    {
        // 打开文件，使用追加模式
        output_fd = open(output_path, O_WRONLY | O_CREAT | O_APPEND, 0644);
        if (output_fd < 0) 
        {
            // 打开失败，回退到stderr
            output_fd = STDERR_FILENO;
            safe_log_level_fmt(LOG_ERROR, "[memhook] 打开文件失败, 使用stderr\n");
        }
    }

    const char* interval_str = getenv("MEMHOOK_INTERVAL");
    if (interval_str)
    {
        timer_interval = atoi(interval_str);
        if (timer_interval <= 0)
        {
            timer_interval = 30;
        }
    }

    const char* verbose_str = getenv("MEMHOOK_VERBOSE");
    if (verbose_str && strcmp(verbose_str, "1") == 0)
    {
        default_loglevel = LOG_DEBUG;
    }
}

// ===== 定时器线程 =====
void* timer_thread_func(void* arg)
{
    while (timer_running)
    {
        sleep(timer_interval);
        if (timer_running) 
        {
            print_memory_stats();
            print_memory_leaks();
        }
    }
    return NULL;
}

// ============== Constructor - 初始化 ==============

extern "C" void CONSTRUCTOR init_memhook(void)
{
    if (memhook_initialized)
    {
        return;
    }

    init_output();

    // 时区信息缓存预加载
    time_t dummy = time(NULL);
    char timebuff[32];
    safe_time_translate(dummy, timebuff, sizeof(timebuff));
    safe_log_level_fmt(LOG_INFO, "%s\n", timebuff);

    // 预加载backtrace符号缓存
    void *buf[16];
    int cnt = backtrace(buf, 16);
    char **sym = backtrace_symbols(buf, cnt);
    if(sym) free(sym);

    safe_log_level_fmt(LOG_INFO, "\n");
    safe_log_level_fmt(LOG_INFO, "╔════════════════════════════════════════════════════════╗\n");
    safe_log_level_fmt(LOG_INFO, "║     完整Memhook初始化 (Constructor)                    ║\n");
    safe_log_level_fmt(LOG_INFO, "║     支持: malloc/free/calloc/realloc                   ║\n");
    safe_log_level_fmt(LOG_INFO, "║           new/delete/mmap/munmap/mremap                ║\n");
    safe_log_level_fmt(LOG_INFO, "╚════════════════════════════════════════════════════════╝\n");
    safe_log_level_fmt(LOG_INFO, "\n");

    // 初始化C函数指针
    safe_log_level_fmt(LOG_INFO, "[INIT] 初始化C内存函数...\n");
    original_malloc = (void*(*)(size_t))try_dlsym("malloc");
    original_calloc = (void*(*)(size_t, size_t))try_dlsym("calloc");
    original_realloc = (void*(*)(void*, size_t))try_dlsym("realloc");
    original_free = (void(*)(void*))try_dlsym("free");

    if (!original_malloc || !original_free)
    {
        safe_log_level_fmt(LOG_ERROR, "[ERROR] 无法获取C内存函数\n");
        abort();
    }
    safe_log_level_fmt(LOG_INFO, "[INIT] ✓ malloc/free/calloc/realloc 初始化完成\n");

    // 初始化C++函数指针, 兼容性处理32位平台和64位平台
    safe_log_level_fmt(LOG_INFO, "[INIT] 初始化C++内存函数...\n");
    original_new = (void*(*)(size_t))try_dlsym("_Znwm");
    if (!original_new) 
    {
        original_new = (void*(*)(size_t))try_dlsym("_Znwj");
    }

    if (!original_new) 
    {
        safe_log_level_fmt(LOG_ERROR, "[ERROR] 无法获取operator new\n");
        abort();
    }

    original_new_array = (void*(*)(size_t))try_dlsym("_Znam");
    if (!original_new_array) 
    {
        original_new_array = (void*(*)(size_t))try_dlsym("_Znaj");
    }

    if (!original_new_array) 
    {
        safe_log_level_fmt(LOG_ERROR, "[ERROR] 无法获取operator new[]\n");
        abort();
    }

    original_new_nothrow = (void*(*)(size_t, std::nothrow_t const&))try_dlsym("_ZnwmRKSt9nothrow");
    if (!original_new_nothrow) 
    {
        original_new_nothrow = (void*(*)(size_t, std::nothrow_t const&))try_dlsym("_ZnwjRKSt9nothrow");
    }

    if (!original_new_nothrow) 
    {
        safe_log_level_fmt(LOG_ERROR, "[ERROR] 无法获取operator new(nothrow)\n");
    }

    original_new_array_nothrow = (void*(*)(size_t, std::nothrow_t const&))try_dlsym("_ZnamRKSt9nothrow");
    if (!original_new_array_nothrow) 
    {
        original_new_array_nothrow = (void*(*)(size_t, std::nothrow_t const&))try_dlsym("_ZnajRKSt9nothrow");
    }

    if (!original_new_array_nothrow) 
    {
        safe_log_level_fmt(LOG_ERROR, "[ERROR] 无法获取operator new[](nothrow)\n");
    }

    original_delete = (void(*)(void*))try_dlsym("_ZdlPv");
    original_delete_array = (void(*)(void*))try_dlsym("_ZdaPv");
    original_delete_nothrow = (void(*)(void*, std::nothrow_t const&))try_dlsym("_ZdlPvRKSt9nothrow");
    original_delete_array_nothrow = (void(*)(void*, std::nothrow_t const&))try_dlsym("_ZdaPvRKSt9nothrow");

    if (original_new && original_delete)
    {
        safe_log_level_fmt(LOG_INFO, "[INIT] ✓ new/delete 初始化完成\n");
    }
    else
    {
        safe_log_level_fmt(LOG_WARNING, "[INIT] ⚠ new/delete 不可用 (可能未链接libstdc++)\n");
    }

    // 初始化mmap函数指针
    safe_log_level_fmt(LOG_INFO, "[INIT] 初始化mmap函数...\n");
    original_mmap = (void*(*)(void*, size_t, int, int, int, off_t))
                    dlsym(RTLD_NEXT, "mmap");
    original_munmap = (int(*)(void*, size_t))dlsym(RTLD_NEXT, "munmap");
    original_mremap = (void*(*)(void*, size_t, size_t, int, ...))
                      dlsym(RTLD_NEXT, "mremap");

    if (!original_mmap || !original_munmap)
    {
        safe_log_level_fmt(LOG_ERROR, "[ERROR] 无法获取mmap函数\n");
        abort();
    }
    safe_log_level_fmt(LOG_INFO, "[INIT] ✓ mmap/munmap/mremap 初始化完成\n");

    // 初始化互斥锁
    safe_log_level_fmt(LOG_INFO, "[INIT] 初始化互斥锁...\n");
    pthread_mutex_init(&hook_lock, NULL);
    safe_log_level_fmt(LOG_INFO, "[INIT] ✓ 互斥锁初始化完成\n");

    // 初始化统计信息
    safe_log_level_fmt(LOG_INFO, "[INIT] 初始化统计信息...\n");
    memset(&stats, 0, sizeof(stats));
    memset(records, 0, sizeof(records));
    record_count = 0;
    safe_log_level_fmt(LOG_INFO, "[INIT] ✓ 统计信息初始化完成\n");

    memhook_initialized = 1;

    safe_log_level_fmt(LOG_INFO, "\n");
    safe_log_level_fmt(LOG_INFO, "✓ 完整Memhook初始化成功！\n");
    safe_log_level_fmt(LOG_INFO, "\n");

    timer_running = 1;
    pthread_attr_t attr;

    // 1. 初始化属性
    pthread_attr_init(&attr);

    // 2. 设置栈大小 256KB
    size_t stack_sz = 256 * 1024;
    pthread_attr_setstacksize(&attr, stack_sz);
    pthread_create(&timer_thread, &attr, timer_thread_func, NULL);
    // 4. 属性用完销毁，释放资源
    pthread_attr_destroy(&attr);
}

// ============== Destructor - 清理 ==============

void DESTRUCTOR cleanup_memhook(void)
{
    if (!memhook_initialized)
    {
        return;
    }

    timer_running = 0;
    pthread_join(timer_thread, NULL);

    safe_log_level_fmt(LOG_INFO, "\n");
    safe_log_level_fmt(LOG_INFO, "╔════════════════════════════════════════════════════════╗\n");
    safe_log_level_fmt(LOG_INFO, "║     完整Memhook清理 (Destructor)                       ║\n");
    safe_log_level_fmt(LOG_INFO, "╚════════════════════════════════════════════════════════╝\n");
    safe_log_level_fmt(LOG_INFO, "\n");

    print_memory_stats();
    print_memory_leaks();

    pthread_mutex_destroy(&hook_lock);
    memhook_initialized = 0;

    safe_log_level_fmt(LOG_INFO, "\n");
    safe_log_level_fmt(LOG_INFO, "✓ 完整Memhook清理完成！\n");
    safe_log_level_fmt(LOG_INFO, "\n");

    if (output_fd != STDERR_FILENO && output_fd != STDOUT_FILENO)
    {
        close(output_fd);
    }
}

// ============== 辅助函数 ==============

static int find_record(void* ptr)
{
    for (int i = 0; i < record_count; i++)
    {
        if (records[i].ptr == ptr)
        {
            return i;
        }
    }
    return -1;
}

static const char* get_op_name(MemoryOpType op)
{
    switch (op)
    {
        case OP_MALLOC: return "malloc";
        case OP_FREE: return "free";
        case OP_CALLOC: return "calloc";
        case OP_REALLOC: return "realloc";
        case OP_NEW: return "new";
        case OP_DELETE: return "delete";
        case OP_MMAP: return "mmap";
        case OP_MUNMAP: return "munmap";
        case OP_MREMAP: return "mremap";
        default: return "unknown";
    }
}

static void add_record(void* ptr, size_t size, MemoryOpType op_type)
{
    if (record_count >= MAX_RECORDS)
    {
        safe_log_level_fmt(LOG_WARNING, "[WARN] 记录缓冲区已满\n");
        return;
    }

    AllocationRecord* rec = &records[record_count];
    rec->ptr = ptr;
    rec->size = size;
    rec->alloc_time = time(NULL);
    rec->op_type = op_type;
    rec->thread_id = syscall(SYS_gettid);

    if (ENABLE_BACKTRACE)
    {
        rec->backtrace_size = backtrace(rec->backtrace, BACKTRACE_SIZE);
    }

    record_count++;

    if (ENABLE_STATS)
    {
        stats.total_allocated += size;
        stats.active_allocations++;
        stats.current_usage = stats.total_allocated - stats.total_freed;

        if (stats.current_usage > stats.peak_usage)
        {
            stats.peak_usage = stats.current_usage;
        }

        // 按操作类型统计
        switch (op_type)
        {
            case OP_MALLOC:
                stats.malloc_total += size;
                stats.malloc_count++;
                break;
            case OP_CALLOC:
                stats.calloc_total += size;
                stats.calloc_count++;
                break;
            case OP_REALLOC:
                stats.realloc_total += size;
                stats.realloc_count++;
                break;
            case OP_NEW:
                stats.new_total += size;
                stats.new_count++;
                break;
            case OP_MMAP:
                stats.mmap_total += size;
                stats.mmap_count++;
                break;
            case OP_MREMAP:
                stats.mremap_total += size;
                stats.mremap_count++;
                break;
            default:
                break;
        }
    }
}

static void remove_record(void* ptr, size_t freed_size)
{
    int idx = find_record(ptr);
    if (idx >= 0)
    {
        AllocationRecord* rec = &records[idx];

        stats.total_freed += rec->size;
        stats.active_allocations--;
        stats.current_usage = stats.total_allocated - stats.total_freed;

        // 按操作类型统计
        switch (rec->op_type)
        {
            case OP_MALLOC:
                stats.free_total += rec->size;
                stats.free_count++;
                break;
            case OP_CALLOC:
                stats.free_total += rec->size;
                stats.free_count++;
                break;
            case OP_REALLOC:
                stats.free_total += rec->size;
                stats.free_count++;
                break;
            case OP_NEW:
                stats.delete_total += rec->size;
                stats.delete_count++;
                break;
            case OP_MMAP:
                stats.munmap_total += rec->size;
                stats.munmap_count++;
                break;
            case OP_MREMAP:
                stats.munmap_total += rec->size;
                stats.munmap_count++;
                break;
            default:
                break;
        }

        records[idx] = records[record_count - 1];
        record_count--;
    }
}

// ============== C内存函数Hook ==============

void* malloc(size_t size)
{
    if (!memhook_initialized)
    {
        return ((void*(*)(size_t))dlsym(RTLD_NEXT, "malloc"))(size);
    }

    if (in_hook)
    {
        return original_malloc(size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_malloc(size);

    if (ptr)
    {
        add_record(ptr, size, OP_MALLOC);
        safe_log_level_fmt(LOG_DEBUG, "[malloc] %p (%zu bytes)\n", ptr, size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

extern "C" void* calloc(size_t nmemb, size_t size)
{
    if (!memhook_initialized)
    {
        // dlsym函数会调用calloc，导致死循环递归调用，直接采用原生别名
        void *p = __libc_calloc(nmemb, size);
        return p;
    }

    if (in_hook)
    {
        return original_calloc(nmemb, size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_calloc(nmemb, size);
    size_t total_size = nmemb * size;

    if (ptr)
    {
        add_record(ptr, total_size, OP_CALLOC);
        safe_log_level_fmt(LOG_DEBUG, "[calloc] %p (%zu * %zu = %zu bytes)\n",
                    ptr, nmemb, size, total_size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

void* realloc(void* ptr, size_t size)
{
    if (!memhook_initialized)
    {
        return ((void*(*)(void*, size_t))dlsym(RTLD_NEXT, "realloc"))(ptr, size);
    }

    if (in_hook)
    {
        return original_realloc(ptr, size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* new_ptr = original_realloc(ptr, size);

    if (ptr)
    {
        remove_record(ptr, 0);
    }

    if (new_ptr)
    {
        add_record(new_ptr, size, OP_REALLOC);
        safe_log_level_fmt(LOG_DEBUG, "[realloc] %p -> %p (%zu bytes)\n", ptr, new_ptr, size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return new_ptr;
}

void free(void* ptr)
{
    if (!memhook_initialized)
    {
        ((void(*)(void*))dlsym(RTLD_NEXT, "free"))(ptr);
        return;
    }

    if (in_hook)
    {
        original_free(ptr);
        return;
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    if (ptr)
    {
        remove_record(ptr, 0);
        safe_log_level_fmt(LOG_DEBUG, "[free] %p\n", ptr);
    }

    original_free(ptr);

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;
}

// ============== C++内存函数Hook ==============

// operator new
void* operator new(size_t size)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_new)
    {
        return original_malloc(size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_new(size);

    if (ptr)
    {
        add_record(ptr, size, OP_NEW);
        safe_log_level_fmt(LOG_DEBUG, "[new] %p (%zu bytes)\n", ptr, size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

// operator new[]
void* operator new[](size_t size)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_new_array)
    {
        return original_malloc(size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_new_array(size);

    if (ptr)
    {
        add_record(ptr, size, OP_NEW);
        safe_log_level_fmt(LOG_DEBUG, "[new[]] %p (%zu bytes)\n", ptr, size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

void* operator new(size_t size, std::nothrow_t const& tag) noexcept
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_new_nothrow)
    {
        return original_malloc(size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_new_nothrow(size, tag);

    if (ptr)
    {
        add_record(ptr, size, OP_NEW);
        safe_log_level_fmt(LOG_DEBUG, "[new(nothrow)] %p (%zu bytes)\n", ptr, size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

void* operator new[](size_t size, std::nothrow_t const& tag) noexcept
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_new_array_nothrow)
    {
        return original_malloc(size);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_new_array_nothrow(size, tag);

    if (ptr)
    {
        add_record(ptr, size, OP_NEW);
        safe_log_level_fmt(LOG_DEBUG, "[new[](nothrow)] %p (%zu bytes)\n", ptr, size);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

// operator delete
void operator delete(void* ptr)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_delete)
    {
        original_free(ptr);
        return;
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    if (ptr)
    {
        remove_record(ptr, 0);
        safe_log_level_fmt(LOG_DEBUG, "[delete] %p\n", ptr);
    }

    original_delete(ptr);

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;
}

// operator delete[]
void operator delete[](void* ptr)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_delete_array)
    {
        original_free(ptr);
        return;
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    if (ptr)
    {
        remove_record(ptr, 0);
        safe_log_level_fmt(LOG_DEBUG, "[delete[]] %p\n", ptr);
    }

    original_delete_array(ptr);

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;
}

void operator delete(void* ptr, std::nothrow_t const& tag)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_delete_nothrow)
    {
        original_free(ptr);
        return;
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    if (ptr)
    {
        remove_record(ptr, 0);
        safe_log_level_fmt(LOG_DEBUG, "[delete] %p\n", ptr);
    }

    original_delete_nothrow(ptr, tag);

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;
}

void operator delete[](void* ptr, std::nothrow_t const& tag)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_delete_array_nothrow)
    {
        original_free(ptr);
        return;
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    if (ptr)
    {
        remove_record(ptr, 0);
        safe_log_level_fmt(LOG_DEBUG, "[delete[](nothrow)] %p\n", ptr);
    }

    original_delete_array_nothrow(ptr, tag);

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;
}

// ============== mmap/munmap/mremap Hook ==============

void* mmap(void* addr, size_t length, int prot, int flags, int fd, off_t offset)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook)
    {
        return original_mmap(addr, length, prot, flags, fd, offset);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    void* ptr = original_mmap(addr, length, prot, flags, fd, offset);

    if (ptr != MAP_FAILED)
    {
        add_record(ptr, length, OP_MMAP);
        safe_log_level_fmt(LOG_DEBUG, "[mmap] %p (%zu bytes, fd=%d, offset=%ld)\n",
                ptr, length, fd, offset);
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return ptr;
}

int munmap(void* addr, size_t length)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook)
    {
        return original_munmap(addr, length);
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    if (addr)
    {
        remove_record(addr, length);
        safe_log_level_fmt(LOG_DEBUG, "[munmap] %p (%zu bytes)\n", addr, length);
    }

    int result = original_munmap(addr, length);

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return result;
}

void* mremap(void* old_address, size_t old_size, size_t new_size,
             int flags, ...)
{
    if (!memhook_initialized)
    {
        init_memhook();
    }

    if (in_hook || !original_mremap)
    {
        return MAP_FAILED;
    }

    in_hook = 1;
    pthread_mutex_lock(&hook_lock);

    // 处理可变参数
    void* new_address = NULL;
    if (flags & MREMAP_FIXED)
    {
        va_list args;
        va_start(args, flags);
        new_address = va_arg(args, void*);
        va_end(args);
        void* ptr = original_mremap(old_address, old_size, new_size, flags, new_address);
        if (ptr != MAP_FAILED) 
        {
            remove_record(old_address, old_size);
            add_record(ptr, new_size, OP_MREMAP);
            safe_log_level_fmt(LOG_DEBUG, "[mremap] %p (%zu) -> %p (%zu bytes)\n",
                    old_address, old_size, ptr, new_size);
        }
    }
    else
    {
        void* ptr = original_mremap(old_address, old_size, new_size, flags);
        if (ptr != MAP_FAILED)
        {
            remove_record(old_address, old_size);
            add_record(ptr, new_size, OP_MREMAP);
            safe_log_level_fmt(LOG_DEBUG, "[mremap] %p (%zu) -> %p (%zu bytes)\n",
                    old_address, old_size, ptr, new_size);
        }
    }

    pthread_mutex_unlock(&hook_lock);
    in_hook = 0;

    return new_address;
}

// ============== 统计函数 ==============

void print_memory_stats(void)
{
    pthread_mutex_lock(&hook_lock);

    safe_log_level_fmt(LOG_INFO, "\n");
    safe_log_level_fmt(LOG_INFO, "╔════════════════════════════════════════════════════════╗\n");
    safe_log_level_fmt(LOG_INFO, "║              内存统计信息 (Memory Stats)               ║\n");
    safe_log_level_fmt(LOG_INFO, "╚════════════════════════════════════════════════════════╝\n");
    safe_log_level_fmt(LOG_INFO, "\n");

    // 综合统计
    safe_log_level_fmt(LOG_INFO, "【综合统计】\n");
    safe_log_level_fmt(LOG_INFO, "总分配: %zu bytes (%.2f MB)\n",
           stats.total_allocated, stats.total_allocated / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "总释放: %zu bytes (%.2f MB)\n",
           stats.total_freed, stats.total_freed / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "当前使用: %zu bytes (%.2f MB)\n",
           stats.current_usage, stats.current_usage / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "峰值使用: %zu bytes (%.2f MB)\n",
           stats.peak_usage, stats.peak_usage / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "活跃分配: %zu\n\n", stats.active_allocations);

    // malloc/free 统计
    safe_log_level_fmt(LOG_INFO, "【malloc/free 统计】\n");
    safe_log_level_fmt(LOG_INFO, "malloc: %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.malloc_count, stats.malloc_total, stats.malloc_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "free:   %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.free_count, stats.free_total, stats.free_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "\n");

    // calloc/realloc 统计
    safe_log_level_fmt(LOG_INFO, "【calloc/realloc 统计】\n");
    safe_log_level_fmt(LOG_INFO, "calloc:  %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.calloc_count, stats.calloc_total, stats.calloc_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "realloc: %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.realloc_count, stats.realloc_total, stats.realloc_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "\n");

    // new/delete 统计
    safe_log_level_fmt(LOG_INFO, "【new/delete 统计】\n");
    safe_log_level_fmt(LOG_INFO, "new:    %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.new_count, stats.new_total, stats.new_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "delete: %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.delete_count, stats.delete_total, stats.delete_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "\n");

    // mmap/munmap 统计
    safe_log_level_fmt(LOG_INFO, "【mmap/munmap 统计】\n");
    safe_log_level_fmt(LOG_INFO, "mmap:   %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.mmap_count, stats.mmap_total, stats.mmap_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "munmap: %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.munmap_count, stats.munmap_total, stats.munmap_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "\n");

    // mremap 统计
    safe_log_level_fmt(LOG_INFO, "【mremap 统计】\n");
    safe_log_level_fmt(LOG_INFO, "mremap: %zu次, 共 %zu bytes (%.2f MB)\n",
           stats.mremap_count, stats.mremap_total, stats.mremap_total / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "\n");

    pthread_mutex_unlock(&hook_lock);
}

void print_memory_leaks(void)
{
    pthread_mutex_lock(&hook_lock);

    safe_log_level_fmt(LOG_INFO, "╔════════════════════════════════════════════════════════╗\n");
    safe_log_level_fmt(LOG_INFO, "║            内存泄漏检测 (Memory Leaks)                 ║\n");
    safe_log_level_fmt(LOG_INFO, "╚════════════════════════════════════════════════════════╝\n");
    safe_log_level_fmt(LOG_INFO, "\n");

    if (record_count == 0)
    {
        safe_log_level_fmt(LOG_INFO, "✓ 没有检测到内存泄漏\n");
        pthread_mutex_unlock(&hook_lock);
        return;
    }

    safe_log_level_fmt(LOG_INFO, "✗ 检测到 %d 个内存泄漏:\n\n", record_count);

    size_t total_leaked = 0;
    int malloc_leaks = 0, new_leaks = 0, mmap_leaks = 0;

    for (int i = 0; i < record_count; i++)
    {
        char timeBuff[64];
        AllocationRecord* rec = &records[i];
        total_leaked += rec->size;

        safe_time_translate(rec->alloc_time, timeBuff, sizeof(timeBuff));

        const char* op_name = get_op_name(rec->op_type);

        safe_log_level_fmt(LOG_DEBUG, "泄漏 #%d: %s %p (%zu bytes)\n", i + 1, op_name, rec->ptr, rec->size);
        safe_log_level_fmt(LOG_DEBUG, "  分配时间: %s", timeBuff);
        safe_log_level_fmt(LOG_DEBUG, "  线程ID: %d\n", rec->thread_id);

        if (ENABLE_BACKTRACE && rec->backtrace_size > 0)
        {
            safe_log_level_fmt(LOG_DEBUG, "  调用栈:\n");
            if (default_loglevel <= LOG_DEBUG)
            {
                backtrace_symbols_fd(rec->backtrace, rec->backtrace_size, output_fd);
            }
        }
        safe_log_level_fmt(LOG_DEBUG, "\n");

        // 统计泄漏类型
        if (rec->op_type == OP_MALLOC || rec->op_type == OP_CALLOC || 
            rec->op_type == OP_REALLOC)
        {
            malloc_leaks++;
        }
        else if (rec->op_type == OP_NEW)
        {
            new_leaks++;
        }
        else if (rec->op_type == OP_MMAP || rec->op_type == OP_MREMAP)
        {
            mmap_leaks++;
        }
    }

    safe_log_level_fmt(LOG_INFO, "════════════════════════════════════════════════════════\n");
    safe_log_level_fmt(LOG_INFO, "总泄漏量: %zu bytes (%.2f MB)\n", 
           total_leaked, total_leaked / (1024.0 * 1024.0));
    safe_log_level_fmt(LOG_INFO, "泄漏分布:\n");
    safe_log_level_fmt(LOG_INFO, "  malloc/calloc/realloc: %d个\n", malloc_leaks);
    safe_log_level_fmt(LOG_INFO, "  new/delete: %d个\n", new_leaks);
    safe_log_level_fmt(LOG_INFO, "  mmap/munmap/mremap: %d个\n", mmap_leaks);
    safe_log_level_fmt(LOG_INFO, "\n");

    pthread_mutex_unlock(&hook_lock);
}

// ============== 导出函数 ==============

void memhook_print_stats(void)
{
    print_memory_stats();
}

void memhook_print_leaks(void)
{
    print_memory_leaks();
}

size_t memhook_get_current_usage(void)
{
    return stats.current_usage;
}

size_t memhook_get_peak_usage(void)
{
    return stats.peak_usage;
}