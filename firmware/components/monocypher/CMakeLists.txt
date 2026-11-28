# Monocypher 4.0.3 (dual BSD-2-Clause / CC0-1.0), vendored unmodified.
# Only the Ed25519 verifier is used (UNLOCK token check).
idf_component_register(SRCS "src/monocypher.c" "src/optional/monocypher-ed25519.c"
                       INCLUDE_DIRS "src" "src/optional")
# Upstream code; keep the build quiet without touching the sources.
target_compile_options(${COMPONENT_LIB} PRIVATE -Wno-unused-function)
