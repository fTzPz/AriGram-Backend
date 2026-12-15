# AriVPN 0.2.0 partial compilation report

Date: 2026-12-15. Source candidates:
- Android e2495bc6f39d52270c373dcc31981f085ce7d6d0
- Windows 33ec51f95b7714900a919c7c47d6ee0ae91f950e

Independent Java and C++ source files and their tests were retrieved from the exact commits, reconstructed locally and compared using Git blob SHA-1. All eight hashes matched. The Java classes were compiled with OpenJDK 21 using javac --release 17. C++ tests were compiled on Linux using g++ -std=c++20 -Wall -Wextra -Werror.

| Suite | Assertions passed |
| --- | ---: |
| Android VpnControlEpochTest | 11 |
| Android VpnPathHealthTest | 13 |
| Windows service_recovery_test | 50 |
| Windows service_probe_epoch_test | 11 |
| Total | 85 |

These deterministic tests cover scheduling, deadlines, cancellation, stale events, and finite recovery budgets. They are not native tunnel, Android, Windows or network acceptance tests. The new Orbit v3 parser/UI and full source tree were not compiled.

Full compilation is blocked in this environment: Android SDK 36, Gradle distribution, Gson and native AARs unavailable; Google SDK host DNS lookup fails. Qt6 development configuration and a Windows toolchain are not present. No paid hosted CI was invoked. No APK, EXE, signing evidence or published installable artifact was produced.

Next build: use the existing Android client/build-universal.sh on Linux/WSL with JDK, SDK and network access. Windows requires the existing client/build-windows.ps1 on an authorized Windows build host with MSVC, Qt6, Python, CMake and optional Inno Setup. Preserve local signing keys, keep credentials outside source control, perform the full regression and real device tests before distribution.
