/*
 * Kanki Warp native bridge.
 *
 * - kanki: our own core (libkanki.so, Go), opened with dlopen so a missing or broken library is
 *   a readable error instead of a crash at System.loadLibrary. It takes the TUN itself and
 *   answers every call with a JSON string handed back to kanki_free.
 * - log: stderr goes nowhere on Android. It is turned into a pipe; a thread keeps the last
 *   lines in a ring that Kotlin drains for the log screen (a Go panic lands there).
 */
#include <jni.h>
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <android/log.h>

#define TAG "KankiWarp"

/* ------------------------------------------------------------------ log pipe */

#define RING 65536
static char ring[RING];
static size_t ring_len;
static pthread_mutex_t ring_lock = PTHREAD_MUTEX_INITIALIZER;
static int log_started;
static pthread_mutex_t log_start_lock = PTHREAD_MUTEX_INITIALIZER;

static void ring_put(const char *data, size_t n) {
    pthread_mutex_lock(&ring_lock);
    if (n >= RING) {
        data += n - (RING - 1);
        n = RING - 1;
    }
    if (ring_len + n >= RING) {
        size_t drop = ring_len + n - (RING - 1);
        memmove(ring, ring + drop, ring_len - drop);
        ring_len -= drop;
    }
    memcpy(ring + ring_len, data, n);
    ring_len += n;
    pthread_mutex_unlock(&ring_lock);
}

static void *log_reader(void *arg) {
    int fd = (int) (intptr_t) arg;
    char buf[2048];
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf - 1);
        if (n <= 0) break;
        ring_put(buf, (size_t) n);
        buf[n] = 0;
        __android_log_write(ANDROID_LOG_INFO, TAG, buf);
    }
    close(fd);
    return NULL;
}

static void start_log(void) {
    pthread_mutex_lock(&log_start_lock);
    if (log_started) {
        pthread_mutex_unlock(&log_start_lock);
        return;
    }
    int p[2];
    if (pipe(p) != 0) {
        pthread_mutex_unlock(&log_start_lock);
        return;
    }
    pthread_t t;
    /* the reader first: stderr is only moved onto a pipe somebody reads */
    if (pthread_create(&t, NULL, log_reader, (void *) (intptr_t) p[0]) != 0) {
        close(p[0]);
        close(p[1]);
        pthread_mutex_unlock(&log_start_lock);
        return;
    }
    pthread_detach(t);
    setvbuf(stderr, NULL, _IOLBF, 0);
    if (dup2(p[1], STDERR_FILENO) >= 0) log_started = 1;
    /* on failure the reader sees end of file once p[1] is closed, and ends; p[0] is its to close */
    close(p[1]);
    pthread_mutex_unlock(&log_start_lock);
}

/* ---------------------------------------------------------------------- JNI */

#define FN(name) Java_cafe_kankipro_warp_core_Native_##name

JNIEXPORT jstring JNICALL FN(drainLog)(JNIEnv *env, jclass c) {
    pthread_mutex_lock(&ring_lock);
    if (ring_len == 0) {
        pthread_mutex_unlock(&ring_lock);
        return NULL;
    }
    char *copy = malloc(ring_len + 1);
    if (!copy) {
        pthread_mutex_unlock(&ring_lock);
        return NULL;
    }
    memcpy(copy, ring, ring_len);
    copy[ring_len] = 0;
    ring_len = 0;
    pthread_mutex_unlock(&ring_lock);
    /* NewStringUTF wants modified UTF-8; a Go panic is ASCII, but be safe. */
    for (char *p = copy; *p; p++)
        if ((unsigned char) *p >= 0x80) *p = '?';
    jstring s = (*env)->NewStringUTF(env, copy);
    if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    free(copy);
    return s;
}

/* --------------------------------------------------------------------- kanki */

typedef char *(*fn_k_str)(void);
typedef char *(*fn_k_arg)(const char *);
typedef void (*fn_k_void)(void);
typedef void (*fn_k_free)(char *);

static void *kanki;
static fn_k_str k_version, k_status, k_log;
static fn_k_arg k_start, k_register, k_scan, k_import, k_probe;
static fn_k_arg k_helper; /* optional: a core without it still loads */
static fn_k_arg k_crash_file;     /* optional: a core without it still loads */
static fn_k_str k_scan_progress;  /* optional, as above */
static fn_k_void k_stop, k_scan_cancel;
static fn_k_free k_free;
static char kanki_error[512];
static pthread_mutex_t kanki_lock = PTHREAD_MUTEX_INITIALIZER;

#define KSYM(var, type, name)                                                        \
    do {                                                                             \
        var = (type) dlsym(kanki, name);                                             \
        if (!var) {                                                                  \
            snprintf(kanki_error, sizeof kanki_error, "missing symbol %s", name);    \
            goto bad;                                                                \
        }                                                                            \
    } while (0)

static int load_kanki(void) {
    pthread_mutex_lock(&kanki_lock);
    if (kanki && k_free) {
        pthread_mutex_unlock(&kanki_lock);
        return 1;
    }
    if (!kanki) kanki = dlopen("libkanki.so", RTLD_NOW | RTLD_LOCAL);
    if (!kanki) {
        snprintf(kanki_error, sizeof kanki_error, "libkanki.so: %s", dlerror());
        __android_log_print(ANDROID_LOG_ERROR, "kwarp", "%s", kanki_error);
        pthread_mutex_unlock(&kanki_lock);
        return 0;
    }
    KSYM(k_version, fn_k_str, "kanki_version");
    KSYM(k_status, fn_k_str, "kanki_status");
    KSYM(k_log, fn_k_str, "kanki_log");
    KSYM(k_start, fn_k_arg, "kanki_start");
    KSYM(k_register, fn_k_arg, "kanki_register");
    KSYM(k_stop, fn_k_void, "kanki_stop");
    KSYM(k_free, fn_k_free, "kanki_free");
    KSYM(k_scan, fn_k_arg, "kanki_scan");
    KSYM(k_scan_cancel, fn_k_void, "kanki_scan_cancel");
    KSYM(k_import, fn_k_arg, "kanki_import");
    KSYM(k_probe, fn_k_arg, "kanki_probe");
    k_crash_file = (fn_k_arg) dlsym(kanki, "kanki_crash_file");
    k_scan_progress = (fn_k_str) dlsym(kanki, "kanki_scan_progress");
    k_helper = (fn_k_arg) dlsym(kanki, "kanki_helper");
    kanki_error[0] = 0;
    pthread_mutex_unlock(&kanki_lock);
    return 1;
bad:
    k_free = NULL;
    pthread_mutex_unlock(&kanki_lock);
    return 0;
}

/*
 * Makes raw text something NewStringUTF takes whole (modified UTF-8): valid sequences of one to
 * three bytes stay; a byte that starts no valid sequence (a character cut in half, a stray
 * continuation byte) and every 4-byte character become '?', byte for byte, in place. The core
 * already sends this (jniText, ASCII JSON); this is the second lock on the door.
 */
static void jni_safe(unsigned char *p) {
    while (*p) {
        unsigned char c = *p;
        int n = c < 0x80 ? 1 : (c >= 0xC2 && c <= 0xDF) ? 2 : (c >= 0xE0 && c <= 0xEF) ? 3 : 0;
        int ok = n > 0;
        for (int i = 1; ok && i < n; i++)
            if ((p[i] & 0xC0) != 0x80) ok = 0;
        if (ok && n == 3) {
            unsigned int cp = ((c & 0x0F) << 12) | ((p[1] & 0x3F) << 6) | (p[2] & 0x3F);
            if (cp < 0x800) ok = 0;                   /* overlong */
            if (cp >= 0xD800 && cp <= 0xDFFF) ok = 0; /* a lone surrogate is no character */
        }
        if (!ok) { *p++ = '?'; continue; }
        p += n;
    }
}

static jstring ktake(JNIEnv *env, char *raw) {
    if (raw == NULL) return NULL;
    jni_safe((unsigned char *) raw);
    jstring s = (*env)->NewStringUTF(env, raw);
    if (k_free) k_free(raw);
    if (s == NULL && (*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env); /* out of memory: null, not a throw */
    return s;
}

static jstring kcall(JNIEnv *env, fn_k_arg f, jstring arg) {
    if (f == NULL || arg == NULL) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"bad call\",\"code\":\"CORE_ERROR\"}");
    const char *raw = (*env)->GetStringUTFChars(env, arg, NULL);
    if (!raw) {
        if ((*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
        return NULL;
    }
    char *res = f(raw);
    (*env)->ReleaseStringUTFChars(env, arg, raw);
    return ktake(env, res);
}

JNIEXPORT jstring JNICALL FN(kankiLoad)(JNIEnv *env, jclass c) {
    start_log();
    if (load_kanki()) return NULL;
    char why[sizeof kanki_error];
    pthread_mutex_lock(&kanki_lock);
    memcpy(why, kanki_error, sizeof why);
    pthread_mutex_unlock(&kanki_lock);
    why[sizeof why - 1] = 0;
    jni_safe((unsigned char *) why);
    jstring s = (*env)->NewStringUTF(env, why);
    if (s == NULL && (*env)->ExceptionCheck(env)) (*env)->ExceptionClear(env);
    return s;
}

JNIEXPORT jstring JNICALL FN(kankiVersion)(JNIEnv *env, jclass c) {
    return load_kanki() ? ktake(env, k_version()) : NULL;
}

JNIEXPORT jstring JNICALL FN(kankiStart)(JNIEnv *env, jclass c, jstring cfg) {
    if (!load_kanki()) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"kanki not loaded\"}");
    return kcall(env, k_start, cfg);
}

JNIEXPORT jstring JNICALL FN(kankiRegister)(JNIEnv *env, jclass c, jstring req) {
    if (!load_kanki()) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"kanki not loaded\"}");
    return kcall(env, k_register, req);
}

JNIEXPORT jstring JNICALL FN(kankiStatus)(JNIEnv *env, jclass c) {
    return load_kanki() ? ktake(env, k_status()) : NULL;
}

JNIEXPORT void JNICALL FN(kankiStop)(JNIEnv *env, jclass c) {
    if (load_kanki()) k_stop();
}

JNIEXPORT jstring JNICALL FN(kankiScan)(JNIEnv *env, jclass c, jstring req) {
    if (!load_kanki()) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"kanki not loaded\"}");
    return kcall(env, k_scan, req);
}

JNIEXPORT void JNICALL FN(kankiScanCancel)(JNIEnv *env, jclass c) {
    if (load_kanki()) k_scan_cancel();
}

/* How far the running scan is; null when this core cannot say. */
JNIEXPORT jstring JNICALL FN(kankiScanProgress)(JNIEnv *env, jclass c) {
    if (!load_kanki() || k_scan_progress == NULL) return NULL;
    return ktake(env, k_scan_progress());
}

JNIEXPORT jstring JNICALL FN(kankiImport)(JNIEnv *env, jclass c, jstring req) {
    if (!load_kanki()) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"kanki not loaded\"}");
    return kcall(env, k_import, req);
}

JNIEXPORT jstring JNICALL FN(kankiProbe)(JNIEnv *env, jclass c, jstring req) {
    if (!load_kanki()) return (*env)->NewStringUTF(env, "{\"ok\":false,\"error\":\"kanki not loaded\"}");
    return kcall(env, k_probe, req);
}

JNIEXPORT jstring JNICALL FN(kankiHelper)(JNIEnv *env, jclass c, jstring req) {
    if (!load_kanki() || k_helper == NULL) return NULL;
    return kcall(env, k_helper, req);
}

/* Where the Go runtime writes a crash it cannot recover from; null when this core cannot. */
JNIEXPORT jstring JNICALL FN(kankiCrashFile)(JNIEnv *env, jclass c, jstring path) {
    if (!load_kanki() || k_crash_file == NULL) return NULL;
    return kcall(env, k_crash_file, path);
}

JNIEXPORT jstring JNICALL FN(kankiLog)(JNIEnv *env, jclass c) {
    return load_kanki() ? ktake(env, k_log()) : NULL;
}
