CROSS ?= x86_64-w64-mingw32-
CC = $(CROSS)gcc
WINDRES = $(CROSS)windres
WINDRESFLAGS += --codepage=65001
BUILD = ../dist/windows
TARGET = $(BUILD)/Ferry.exe
INSTALLED = $(BUILD)/installed/Ferry.exe
PACKAGE_OBJECTS = $(addprefix $(BUILD)/app/,package.o common.o startup.o load_config.o)

CPPFLAGS += -DUNICODE -D_UNICODE -D_WIN32_WINNT=0x0a00 -D_FORTIFY_SOURCE=2 \
             -DWIN32_LEAN_AND_MEAN -Ivendor -I$(BUILD)
CFLAGS += -std=c11 -O2 -Wall -Wextra -Wformat=2 -Werror \
          -fstack-protector-strong -ffile-prefix-map=$(CURDIR)=windows -MMD -MP
LDFLAGS += -static -municode -mwindows -Wl,--dynamicbase,--nxcompat,--high-entropy-va,--no-insert-timestamp
LDLIBS += -ladvapi32 -lbcrypt -lcomctl32 -lcomdlg32 -ldwmapi -lgdi32 -liphlpapi \
          -lnetapi32 -lole32 -lshell32 -luuid -luxtheme -lversion -lwinhttp -lws2_32

CORE = app/common.c app/load_config.c app/resources.c app/tls_decoy.c app/hops.c \
       goodbyedpi.c proctrack.c
SOURCE = $(CORE) app/startup.c app/main.c app/setup.c app/service.c app/ipc.c app/dns.c app/doh_proxy.c app/ui.c app/ui_dialogs.c
OBJECTS = $(SOURCE:%.c=$(BUILD)/%.o)
VENDOR = vendor/WinDivert.dll vendor/WinDivert64.sys vendor/WinDivert-source.zip vendor/LICENSE vendor/windivert.h
RESDATA = $(VENDOR) ../LICENSE ../NOTICE

.PHONY: all verify test-binary clean
all: verify $(TARGET)

verify:
	cd vendor && sha256sum --check SHA256SUMS

$(BUILD)/resource_hashes.h: app/make_hashes.py vendor/SHA256SUMS $(RESDATA) | verify
	mkdir -p $(@D)
	python3 app/make_hashes.py > $@

$(BUILD)/%.o: %.c $(BUILD)/resource_hashes.h
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(BUILD)/resources.o: app/Ferry.rc app/Ferry.manifest app/version.rc.inc icon.ico $(RESDATA)
	mkdir -p $(@D)
	$(WINDRES) $(WINDRESFLAGS) -I. $< $@

$(INSTALLED): $(OBJECTS) $(BUILD)/resources.o
	mkdir -p $(@D)
	$(CC) $(LDFLAGS) -s $^ $(LDLIBS) -o $@

$(BUILD)/package_hash.h: app/package_hash.py $(INSTALLED)
	python3 app/package_hash.py $(INSTALLED) > $@

$(BUILD)/app/package.o: $(BUILD)/package_hash.h

$(BUILD)/package-resources.o: app/package.rc app/version.rc.inc app/Ferry.manifest icon.ico $(INSTALLED)
	$(WINDRES) $(WINDRESFLAGS) -I. $< $@

$(TARGET): $(PACKAGE_OBJECTS) $(BUILD)/package-resources.o
	$(CC) $(LDFLAGS) -s $^ $(LDLIBS) -o $@

test-binary: verify $(BUILD)/tests/unit.exe $(BUILD)/tests/ui-layout.exe

$(BUILD)/tests/unit.exe: $(CORE) tests/unit.c $(BUILD)/resources.o $(BUILD)/resource_hashes.h
	mkdir -p $(@D)
	cp vendor/WinDivert.dll vendor/WinDivert64.sys $(@D)
	$(CC) $(CPPFLAGS) -DFERRY_TEST $(filter-out -MMD -MP,$(CFLAGS)) \
	    $(LDFLAGS) -mconsole $(filter %.c %.o,$^) $(LDLIBS) -o $@

$(BUILD)/tests/ui-layout.exe: tests/ui_layout.c app/ui.h app/ferry.h $(BUILD)/resources.o
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(filter-out -MMD -MP,$(CFLAGS)) \
	    $(LDFLAGS) -mconsole $(filter %.c %.o,$^) -lcomctl32 -o $@

clean:
	rm -rf $(BUILD)

-include $(OBJECTS:.o=.d) $(BUILD)/app/package.d

.PHONY: integration-binaries
integration-binaries: $(BUILD)/tests/probe.exe $(BUILD)/tests/fixture.exe

$(BUILD)/tests/probe.exe: tests/probe.c $(addprefix $(BUILD)/app/,common.o setup.o resources.o dns.o doh_proxy.o ipc.o load_config.o)
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(filter-out -MMD -MP,$(CFLAGS)) $(LDFLAGS) -mconsole $^ $(LDLIBS) -o $@

$(BUILD)/tests/fixture.exe: tests/fixture.c $(addprefix $(BUILD)/app/,common.o load_config.o)
	mkdir -p $(@D)
	$(CC) $(CPPFLAGS) $(filter-out -MMD -MP,$(CFLAGS)) $(LDFLAGS) -mconsole $^ $(LDLIBS) -o $@
