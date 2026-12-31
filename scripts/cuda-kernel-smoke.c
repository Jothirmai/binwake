/*
 * Native test oracle for a trusted, authorized GPU runtime. No CUDA headers or
 * link-time CUDA library needed. Executes one PTX kernel and reads back 42.
 * Independent from the static scanner; not a general GPU health check.
 */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>

typedef uint64_t deviceptr;
typedef void *handle;
typedef int result;
#define LOAD(name, prototype) prototype; do { name = (__typeof__(name))dlsym(lib, #name); if (!name) { printf("{\"status\":\"FAIL\",\"stage\":\"resolve " #name "\"}\n"); goto cleanup; } } while (0)
#define CUDA(call) do { result r = (call); if (r != 0) { printf("{\"status\":\"FAIL\",\"stage\":\"%s\",\"cuda_error\":%d}\n", #call, r); goto cleanup; } } while (0)

static const char ptx[] =
    ".version 6.0\n.target sm_52\n.address_size 64\n"
    ".visible .entry store42(.param .u64 dst) {\n"
    " .reg .b64 %rd; .reg .b32 %r;\n"
    " ld.param.u64 %rd, [dst]; mov.u32 %r, 42; "
    " st.global.u32 [%rd], %r; ret;\n}\n";

int main(void) {
    void *lib = dlopen("libcuda.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        puts("{\"status\":\"INCONCLUSIVE\",\"stage\":\"dlopen\",\"reason\":\"CUDA driver library unavailable\"}");
        return 2;
    }

    int rc = 1, count = 0, api = 0, dev = 0;
    uint32_t value = 0;
    handle ctx = NULL, module = NULL, function = NULL;
    deviceptr buf = 0;
    result (*cuMemFree_v2)(deviceptr) = NULL;
    result (*cuModuleUnload)(handle) = NULL;
    result (*cuCtxDestroy_v2)(handle) = NULL;

    LOAD(cuInit, result (*cuInit)(unsigned int));
    LOAD(cuDeviceGetCount, result (*cuDeviceGetCount)(int *));
    LOAD(cuDriverGetVersion, result (*cuDriverGetVersion)(int *));
    LOAD(cuDeviceGet, result (*cuDeviceGet)(int *, int));
    LOAD(cuCtxCreate_v2, result (*cuCtxCreate_v2)(handle *, unsigned int, int));
    LOAD(cuCtxDestroy_v2, (void)0);
    LOAD(cuModuleLoadData, result (*cuModuleLoadData)(handle *, const void *));
    LOAD(cuModuleUnload, (void)0);
    LOAD(cuModuleGetFunction, result (*cuModuleGetFunction)(handle *, handle, const char *));
    LOAD(cuMemAlloc_v2, result (*cuMemAlloc_v2)(deviceptr *, size_t));
    LOAD(cuMemFree_v2, (void)0);
    LOAD(cuMemcpyHtoD_v2, result (*cuMemcpyHtoD_v2)(deviceptr, const void *, size_t));
    LOAD(cuMemcpyDtoH_v2, result (*cuMemcpyDtoH_v2)(void *, deviceptr, size_t));
    LOAD(cuLaunchKernel, result (*cuLaunchKernel)(handle, unsigned int, unsigned int, unsigned int,
        unsigned int, unsigned int, unsigned int, unsigned int, handle, void **, void **));
    LOAD(cuCtxSynchronize, result (*cuCtxSynchronize)(void));

    CUDA(cuInit(0));
    CUDA(cuDeviceGetCount(&count));
    if (count < 1) {
        puts("{\"status\":\"FAIL\",\"stage\":\"no CUDA devices\"}");
        goto cleanup;
    }
    CUDA(cuDriverGetVersion(&api));
    CUDA(cuDeviceGet(&dev, 0));
    CUDA(cuCtxCreate_v2(&ctx, 0, dev));
    CUDA(cuModuleLoadData(&module, ptx));
    CUDA(cuModuleGetFunction(&function, module, "store42"));
    CUDA(cuMemAlloc_v2(&buf, sizeof value));
    CUDA(cuMemcpyHtoD_v2(buf, &value, sizeof value));
    void *args[] = { &buf };
    CUDA(cuLaunchKernel(function, 1, 1, 1, 1, 1, 1, 0, NULL, args, NULL));
    CUDA(cuCtxSynchronize());
    CUDA(cuMemcpyDtoH_v2(&value, buf, sizeof value));
    if (value != 42) {
        printf("{\"status\":\"FAIL\",\"stage\":\"kernel result\",\"value\":%u}\n", value);
        goto cleanup;
    }
    Dl_info info;
    if (dladdr((void *)cuInit, &info) && info.dli_fname)
        fprintf(stderr, "provider_path=%s\n", info.dli_fname);
    printf("{\"status\":\"PASS\",\"devices\":%d,\"cuda_driver_api_version\":%d,\"kernel_result\":%u}\n", count, api, value);
    rc = 0;
cleanup:
    if (buf && cuMemFree_v2) (void)cuMemFree_v2(buf);
    if (module && cuModuleUnload) (void)cuModuleUnload(module);
    if (ctx && cuCtxDestroy_v2) (void)cuCtxDestroy_v2(ctx);
    dlclose(lib);
    return rc;
}
