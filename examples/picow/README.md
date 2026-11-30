# Pico W sample
This is the smb-ls-sync.c example adapted to run on a Pico W.  You will need the Pico-SDK and FreeRTOS-Kernel installed for this to work.  See the CMakeLists.txt file - there's some user configuration needed before the sample can be compiled and run.

libsmb2 draws its random bytes from the SDK's pico_rand (see the top-level
README). To use another source, configure with
`-DSMB2_RANDOM_PROVIDER_SOURCE=/absolute/path/to/board_random.c`: a C source
implementing `int picow_smb2_random(void *buf, size_t len)` that fills all
requested bytes and returns zero, or a positive errno value on failure.
