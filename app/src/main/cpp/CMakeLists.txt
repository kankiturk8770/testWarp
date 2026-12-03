# Kanki Warp JNI bridge: loads our core libkanki.so (built from core/ in CI and
# copied into jniLibs) at runtime and forwards calls; dlopen keeps a missing one
# a readable error instead of a crash at System.loadLibrary.
cmake_minimum_required(VERSION 3.22.1)
project(kwarp C)

add_library(kwarp SHARED bridge.c)
target_compile_options(kwarp PRIVATE -O2 -fvisibility=hidden -Wall -Wextra -Wno-unused-parameter)
find_library(LOG_LIB log)
target_link_libraries(kwarp PRIVATE ${LOG_LIB} dl)
