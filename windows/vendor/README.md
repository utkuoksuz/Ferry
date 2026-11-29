# WinDivert 2.2.2-A

`windivert.h` and the x64 DLL and driver are unmodified from the [official 2.2.2-A release](https://github.com/basil00/WinDivert/releases/tag/v2.2.2). The archive SHA-256 is `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`. `WinDivert-source.zip` is the upstream source snapshot for that tag. The build verifies the five pinned files against `SHA256SUMS`. Windows enforces driver code integrity when the kernel loads the extracted signed driver.

Ferry distributes WinDivert under the LGPL v3 option. The unmodified upstream notices and complete matching source archive are embedded and installed alongside Ferry. To rebuild against a modified WinDivert, update the vendor inputs and their pins, rebuild the package, and use a driver accepted by Windows code-integrity policy. The Ferry source and build instructions are available in this repository.
