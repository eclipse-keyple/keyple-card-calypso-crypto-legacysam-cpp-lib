# keyple-card-calypso-crypto-legacysam-cpp-lib
keyple-card-calypso-crypto-legacysam-cpp-lib

## Building with Conan

This repository is packaged as a [Conan](https://conan.io/) recipe (`conanfile.py`), providing the
`Keyple::Card::Calypso::Crypto::LegacySam` CMake target as `keyple-card-calypso-crypto-legacysam-cpp-lib`. It
requires `keyple-card-generic-cpp-lib/4.0.0`, `keypop-calypso-card-cpp-api/2.2.0`,
`keypop-calypso-crypto-legacysam-cpp-api/1.0.0`, `keypop-calypso-crypto-symmetric-cpp-api/0.1.1` and
`keyple-util-cpp-lib/2.4.1` (all declared with `transitive_headers=True`; the last one is required directly, not
just inherited through `keyple-card-generic-cpp-lib`, because this library's own sources call `keyple-util-cpp-lib`
symbols directly — Conan doesn't propagate a shared dependency's own libs transitively by default), resolved via
Conan instead of `FetchContent`. Downstream keyple recipes should consume this package the same way, with
`self.requires("keyple-card-calypso-crypto-legacysam-cpp-lib/1.0.1")`. The `shared` option (default `True`) controls
whether a shared or static library is built, and `fPIC` is available for static, non-Windows builds.

The unit test suite is opt-in via the `with_tests` option (default `False`), so consumers of the package don't pay
for compiling GoogleTest.

### Local development

Use `conan build` to configure/compile in-tree, in a regular `build/` folder you can inspect, rerun and debug
against (and which generates a `CMakeUserPresets.json` for IDE integration). The build type defaults to `Release`;
pass `-s build_type=Debug` for a debug build, which lands in its own `build/Debug` subfolder alongside `build/Release`:

```bash
# Release build, with the unit test suite, under ./build/Release
conan build . -o with_tests=True --build=missing

# Debug build, under ./build/Debug
conan build . -o with_tests=True -s build_type=Debug --build=missing

# Re-run the tests directly afterwards
./build/Release/bin/keyplecardcalypsocryptolegacysamcpplib_ut
./build/Debug/bin/keyplecardcalypsocryptolegacysamcpplib_ut
```

### Packaging to the local cache

Use `conan create` to export the recipe and package to your local Conan cache, for consumption by other
recipes/repos (no remote upload involved):

```bash
# Build and export the package to the local cache
conan create . --build=missing

# Same, but also build and run the unit test suite as part of the recipe build
conan create . -o with_tests=True --build=missing

# Package a static build instead (default is shared)
conan create . -o shared=False --build=missing
```

### Conan profile

Builds use your default Conan profile. If you don't have one yet, create it with:

```bash
conan profile detect
```
