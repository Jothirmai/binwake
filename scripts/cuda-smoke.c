/* Explicit native CUDA driver/device smoke probe for an authorized staging
 * workload. Compile without CUDA headers; never run on untrusted libraries.
 * This is independent of Binwake's static evidence and does not prove kernels
 * or arbitrary GPU workloads will succeed. */
#include <dlfcn.h>
#include <stdio.h>

typedef int (*init_fn)(unsigned int);
typedef int (*count_fn)(int *);
typedef int (*version_fn)(int *);

int main(void) {
    void *lib = dlopen("libcuda.so.1", RTLD_NOW | RTLD_LOCAL);
    if (!lib) {
        puts("{\"status\":\"INCONCLUSIVE\",\"reason\":\"CUDA driver library unavailable\"}");
        return 2;
    }
    init_fn init = (init_fn)dlsym(lib, "cuInit");
    count_fn count = (count_fn)dlsym(lib, "cuDeviceGetCount");
    version_fn version = (version_fn)dlsym(lib, "cuDriverGetVersion");
    if (!init || !count || !version) {
        puts("{\"status\":\"FAIL\",\"reason\":\"CUDA driver entrypoint missing\"}");
        dlclose(lib);
        return 1;
    }
    int devices = 0, driver = 0, rc = init(0);
    if (rc != 0) {
        printf("{\"status\":\"FAIL\",\"stage\":\"cuInit\",\"cuda_error\":%d}\n", rc);
        dlclose(lib);
        return 1;
    }
    rc = count(&devices);
    if (rc != 0 || devices <= 0) {
        printf("{\"status\":\"FAIL\",\"stage\":\"cuDeviceGetCount\",\"cuda_error\":%d,\"devices\":%d}\n", rc, devices);
        dlclose(lib);
        return 1;
    }
    rc = version(&driver);
    if (rc != 0) {
        printf("{\"status\":\"FAIL\",\"stage\":\"cuDriverGetVersion\",\"cuda_error\":%d}\n", rc);
        dlclose(lib);
        return 1;
    }
    printf("{\"status\":\"PASS\",\"devices\":%d,\"cuda_driver_api_version\":%d}\n", devices, driver);
    dlclose(lib);
    return 0;
}
