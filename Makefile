PLATFORM=macosx
ARCH=arm64

gitlocksnoop: fs_usage.c
	SDKROOT=$(PLATFORM) cc -v -g -O0 -arch $(ARCH) -F./private_tbd/ -framework ktrace -lutil -o gitlocksnoop fs_usage.c
	codesign -f -s - gitlocksnoop

clean:
	rm gitlocksnoop