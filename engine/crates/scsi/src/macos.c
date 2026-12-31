// Standard reports use nonexclusive MMC. Direct sessions keep the same
// SCSI task device from acquisition through the last command.
#include <DiskArbitration/DiskArbitration.h>
#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOBSD.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/scsi/SCSITaskLib.h>
#include <IOKit/storage/IOMedia.h>
#include <IOKit/storage/IOStorageDeviceCharacteristics.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/disk.h>
#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <unistd.h>

#if defined(__MAC_OS_X_VERSION_MIN_REQUIRED) && __MAC_OS_X_VERSION_MIN_REQUIRED < 120000
#ifndef kIOMainPortDefault
#define kIOMainPortDefault kIOMasterPortDefault
#endif
#endif

typedef struct {
    char vendor[64], product[64], revision[64];
} Identity;

typedef struct {
    io_service_t service;
    uint64_t service_id, media_id;
    IOCFPlugInInterface **plugin;
    MMCDeviceInterface **mmc;
    SCSITaskDeviceInterface **dev;
    DASessionRef session;
    DADiskRef disk;
    bool claimed, exclusive, allow_start, media_quiesced;
    bool is_registry, allow_republish;
} MmcHandle;

// Mirrors Task and Reply in macos_task.rs.
typedef struct {
    uint8_t cdb[16], cdb_len;
    bool write;
    uint32_t timeout_ms, len;
    uint8_t *data;
} Task;

typedef struct {
    uint64_t transferred;
    uint32_t result;
    uint8_t status;
    uint8_t sense_len;
    uint8_t sense[64];
    bool mmc;
} Reply;

_Static_assert(sizeof(SCSICmd_INQUIRY_StandardData) == 36, "unexpected INQUIRY layout");
_Static_assert(sizeof(SCSI_Sense_Data) == 18, "unexpected sense layout");
_Static_assert(sizeof(((Reply *)0)->sense) == 64, "unexpected reply sense layout");
_Static_assert(sizeof(Reply) == 80, "unexpected Reply ABI size");
_Static_assert(EPERM == 1 && ENOENT == 2 && EIO == 5 && EACCES == 13 &&
               EBUSY == 16 && EINVAL == 22 && EAGAIN == 35 && ENOTSUP == 45,
               "unexpected Darwin errno values");

static void set_err(int *err_out, int code) {
    if (err_out) *err_out = code;
}

static int ioreturn_to_errno(IOReturn kr) {
    switch (kr) {
        case kIOReturnNoDevice:
        case kIOReturnNotAttached:
            return ENOENT;
        case kIOReturnUnsupported:
        case kIOReturnUnsupportedMode:
            return ENOTSUP;
        case kIOReturnNotPrivileged:
        case kIOReturnNotPermitted:
            return EACCES;
        case kIOReturnBusy:
        case kIOReturnExclusiveAccess:
            return EBUSY;
        case kIOReturnBadArgument:
            return EINVAL;
        default:
            return EIO;
    }
}

static bool property_is(io_service_t node, CFStringRef key, CFTypeRef value) {
    CFTypeRef found = IORegistryEntryCreateCFProperty(node, key, NULL, 0);
    if (!found) return false;
    bool matches = CFEqual(found, value);
    CFRelease(found);
    return matches;
}

static bool optical(io_service_t node) {
    return IOObjectConformsTo(node, "IOBDMedia") || IOObjectConformsTo(node, "IODVDMedia") ||
           IOObjectConformsTo(node, "IOCDMedia");
}

static bool authoring(io_service_t node) {
    return property_is(node, CFSTR(kIOPropertySCSITaskDeviceCategory),
                       CFSTR(kIOPropertySCSITaskAuthoringDevice));
}

static bool optical_service(io_service_t node) {
    return authoring(node) ||
           IOObjectConformsTo(node, "IOSCSIPeripheralDeviceType05") ||
           IOObjectConformsTo(node, "IOBDServices") ||
           IOObjectConformsTo(node, "IODVDServices") ||
           IOObjectConformsTo(node, "IOCDServices");
}

static bool copy_string(CFStringRef s, char *out, size_t size) {
    if (!size) return false;
    out[0] = 0;
    if (!s || CFGetTypeID(s) != CFStringGetTypeID()) return false;
    CFIndex cf_len = CFStringGetLength(s);
    if (cf_len <= 0) return false;
    char tmp[256];
    CFIndex used = 0;
    CFStringGetBytes(s, CFRangeMake(0, cf_len), kCFStringEncodingUTF8,
                     0, false, (UInt8 *)tmp, (CFIndex)(sizeof tmp - 1), &used);
    if (used <= 0) return false;
    size_t start = 0;
    size_t end = (size_t)used;
    while (start < end && (tmp[start] == ' ' || tmp[start] == '\0')) ++start;
    while (end > start && (tmp[end - 1] == ' ' || tmp[end - 1] == '\0')) --end;
    for (size_t i = start; i < end; ++i) {
        if (tmp[i] == '\0') {
            end = i;
            while (end > start && tmp[end - 1] == ' ') --end;
            break;
        }
    }
    size_t trimmed = end - start;
    if (trimmed == 0) return false;
    size_t copy_len = trimmed < size - 1 ? trimmed : size - 1;
    if (copy_len < trimmed) {
        while (copy_len > 0 && ((unsigned char)tmp[start + copy_len] & 0xC0) == 0x80)
            --copy_len;
    }
    if (copy_len == 0) return false;
    memcpy(out, tmp + start, copy_len);
    out[copy_len] = 0;
    return true;
}

static bool identity(io_service_t node, Identity *id) {
    memset(id, 0, sizeof *id);
    CFDictionaryRef dict = IORegistryEntryCreateCFProperty(
        node, CFSTR(kIOPropertyDeviceCharacteristicsKey), NULL, 0);
    if (!dict) return false;
    bool ok = false;
    if (CFGetTypeID(dict) == CFDictionaryGetTypeID()) {
        bool has_product = copy_string(
            CFDictionaryGetValue(dict, CFSTR(kIOPropertyProductNameKey)),
            id->product, sizeof id->product);
        (void)copy_string(
            CFDictionaryGetValue(dict, CFSTR(kIOPropertyVendorNameKey)),
            id->vendor, sizeof id->vendor);
        (void)copy_string(
            CFDictionaryGetValue(dict, CFSTR(kIOPropertyProductRevisionLevelKey)),
            id->revision, sizeof id->revision);
        ok = has_product;
    }
    CFRelease(dict);
    return ok;
}

// Transfer ownership of the current node to its parent, stopping on failure.
static io_service_t parent(io_service_t node) {
    io_service_t next = IO_OBJECT_NULL;
    kern_return_t kr = IORegistryEntryGetParentEntry(node, kIOServicePlane, &next);
    IOObjectRelease(node);
    return kr == KERN_SUCCESS ? next : IO_OBJECT_NULL;
}

// Climb from an optical IOMedia node to its optical service, preferring an
// authoring service when present so registry IDs match uvrip_mmc_list/open,
// while still identifying non-authoring ROM drives via Type05 or IO*Services.
static io_service_t climb_optical_service(io_service_t media) {
    io_service_t cur = media;
    io_service_t fallback = IO_OBJECT_NULL;
    while (cur) {
        if (authoring(cur)) {
            if (fallback) IOObjectRelease(fallback);
            return cur;
        }
        if (optical_service(cur)) {
            if (fallback) IOObjectRelease(fallback);
            IOObjectRetain(cur);
            fallback = cur;
            if (IOObjectConformsTo(cur, "IOSCSIPeripheralDeviceType05")) {
                IOObjectRelease(cur);
                return fallback;
            }
        }
        cur = parent(cur);
    }
    return fallback;
}

// A mounted filesystem may be on a partition. Never climb past an unrelated
// whole disk (for example, a disk image backed by a file on another volume).
// Success with an empty result means we positively identified a non-optical
// whole disk. A failed lookup or a disappearing parent is a resolution error.
static int whole_media(const char *bsd, bool allow_partition, io_service_t *media) {
    *media = IO_OBJECT_NULL;
    CFMutableDictionaryRef match = IOBSDNameMatching(kIOMainPortDefault, 0, bsd);
    if (!match) return EIO;
    io_service_t node = IOServiceGetMatchingService(kIOMainPortDefault, match);
    if (!node) return ENOENT;
    while (node) {
        if (property_is(node, CFSTR(kIOMediaWholeKey), kCFBooleanTrue)) {
            if (optical(node)) *media = node;
            else IOObjectRelease(node);
            return 0;
        }
        if (!allow_partition) {
            IOObjectRelease(node);
            return EINVAL;
        }
        node = parent(node);
    }
    return ENODEV;
}

static int mounted_media(const char *path, io_service_t *media) {
    *media = IO_OBJECT_NULL;
    struct statfs fs;
    if (statfs(path, &fs) != 0) return errno;
    const char *bsd = NULL;
    if (!strncmp(fs.f_mntfromname, "/dev/disk", 9)) bsd = fs.f_mntfromname + 5;
    else if (!strncmp(fs.f_mntfromname, "/dev/rdisk", 10)) bsd = fs.f_mntfromname + 6;
    else return 0;
    int error = whole_media(bsd, true, media);
    // Non-optical APFS snapshots (/dev/diskXsYsZ) have no IOKit BSD media node.
    if (error == ENOENT || error == ENODEV) return 0;
    return error;
}

static bool media_name(io_service_t media, char disk[32]) {
    CFStringRef name = IORegistryEntryCreateCFProperty(media, CFSTR(kIOBSDNameKey), NULL, 0);
    bool ok = copy_string(name, disk, 32);
    if (name) CFRelease(name);
    return ok;
}

int uvrip_optical_disk(const char *path, uint8_t disk[32]) {
    io_service_t media = IO_OBJECT_NULL;
    int error = mounted_media(path, &media);
    if (!media) return error;
    bool ok = media_name(media, (char *)disk);
    IOObjectRelease(media);
    return ok ? 0 : EIO;
}

static const char *authoring_services(io_iterator_t *it) {
    CFMutableDictionaryRef match = IOServiceMatching("IOService");
    if (!match) return "cannot build optical service match";
    const void *key = CFSTR(kIOPropertySCSITaskDeviceCategory);
    const void *value = CFSTR(kIOPropertySCSITaskAuthoringDevice);
    CFDictionaryRef props = CFDictionaryCreate(NULL, &key, &value, 1,
        &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!props) { CFRelease(match); return "cannot build optical property match"; }
    CFDictionarySetValue(match, CFSTR(kIOPropertyMatchKey), props);
    CFRelease(props);
    if (IOServiceGetMatchingServices(kIOMainPortDefault, match, it) != KERN_SUCCESS)
        return "cannot enumerate optical services";
    return NULL;
}

// A missing media child is a valid initial state for a drive with an empty tray.
static bool current_media(io_service_t service, uint64_t *id, char *disk) {
    io_iterator_t it = IO_OBJECT_NULL;
    if (IORegistryEntryCreateIterator(service, kIOServicePlane, kIORegistryIterateRecursively,
                                      &it) != KERN_SUCCESS) return false;
    bool ok = false;
    for (int attempt = 0; attempt <= 5; ++attempt) {
        *id = 0;
        if (disk) disk[0] = 0;
        ok = true;
        bool saw_media = false;
        io_service_t node;
        while ((node = IOIteratorNext(it))) {
            if (IOObjectConformsTo(node, "IOMedia")) saw_media = true;
            if (optical(node) && property_is(node, CFSTR(kIOMediaWholeKey), kCFBooleanTrue)) {
                ok = !*id && IORegistryEntryGetRegistryEntryID(node, id) == KERN_SUCCESS && *id &&
                     (!disk || media_name(node, disk));
            }
            IOObjectRelease(node);
            if (!ok) break;
        }
        if (IOIteratorIsValid(it)) {
            // An unidentified or incomplete media tree must never look empty.
            ok = ok && (!saw_media || *id);
            break;
        }
        ok = false;
        if (attempt < 5) IOIteratorReset(it);
    }
    if (!ok) {
        *id = 0;
        if (disk) disk[0] = 0;
    }
    IOObjectRelease(it);
    return ok;
}

// Mirrors RegistryDrive in macos.rs. Listing never opens the MMC plugin.
typedef struct {
    Identity id;
    char disk[32];
    char volume_label[256];
    uint64_t registry_id;
} RegistryDrive;

static void populate_volume_label(const char *disk, const struct statfs *mounts, int mount_count,
                                  char *out, size_t out_size) {
    if (!out || !out_size) return;
    out[0] = 0;
    if (!disk || !disk[0] || !mounts || mount_count <= 0) return;
    size_t disk_len = strlen(disk);
    for (int i = 0; i < mount_count; ++i) {
        const char *from = mounts[i].f_mntfromname;
        if (strncmp(from, "/dev/", 5) != 0) continue;
        const char *bsd = from + 5;
        if (strncmp(bsd, disk, disk_len) != 0) continue;
        char next = bsd[disk_len];
        if (next != '\0' && next != 's') continue;
        const char *on = mounts[i].f_mntonname;
        size_t len = strlen(on);
        while (len > 1 && on[len - 1] == '/') --len;
        if (len <= 1) continue;
        const char *slash = NULL;
        for (size_t j = len; j > 0; --j) {
            if (on[j - 1] == '/') {
                slash = on + j;
                break;
            }
        }
        const char *base = slash ? slash : on;
        size_t base_len = (size_t)((on + len) - base);
        if (base_len == 0) continue;
        size_t copy_len = base_len < out_size - 1 ? base_len : out_size - 1;
        if (copy_len < base_len) {
            while (copy_len > 0 && ((unsigned char)base[copy_len] & 0xC0) == 0x80)
                --copy_len;
        }
        if (copy_len == 0) continue;
        memcpy(out, base, copy_len);
        out[copy_len] = 0;
        return;
    }
}

static struct statfs *snapshot_mounts(int *out_count) {
    *out_count = 0;
    int estimated = getfsstat(NULL, 0, MNT_NOWAIT);
    if (estimated <= 0 || estimated > 4096) return NULL;
    int capacity = estimated + 16;
    struct statfs *mounts = calloc((size_t)capacity, sizeof *mounts);
    if (!mounts) return NULL;
    int count = getfsstat(mounts, capacity * (int)sizeof *mounts, MNT_NOWAIT);
    if (count <= 0) {
        free(mounts);
        return NULL;
    }
    *out_count = count;
    return mounts;
}

bool uvrip_mmc_list(void *context, void (*add)(void *, const RegistryDrive *)) {
    io_iterator_t it = IO_OBJECT_NULL;
    if (authoring_services(&it)) return false;
    RegistryDrive *rows = NULL;
    size_t count = 0, cap = 0;
    bool valid = false;
    for (int attempt = 0; attempt <= 5; ++attempt) {
        count = 0;
        bool alloc_ok = true;
        io_service_t node;
        while ((node = IOIteratorNext(it))) {
            if (authoring(node)) {
                RegistryDrive row = {0};
                uint64_t media_id = 0;
                if (identity(node, &row.id) && current_media(node, &media_id, row.disk) &&
                    IORegistryEntryGetRegistryEntryID(node, &row.registry_id) == KERN_SUCCESS &&
                    row.registry_id) {
                    if (count == cap) {
                        size_t next_cap = cap ? cap * 2 : 8;
                        RegistryDrive *next = realloc(rows, next_cap * sizeof *rows);
                        if (!next) {
                            alloc_ok = false;
                            IOObjectRelease(node);
                            break;
                        }
                        rows = next;
                        cap = next_cap;
                    }
                    rows[count++] = row;
                }
            }
            IOObjectRelease(node);
        }
        if (!alloc_ok) {
            valid = false;
            break;
        }
        if (IOIteratorIsValid(it)) {
            valid = true;
            break;
        }
        if (attempt < 5) IOIteratorReset(it);
    }
    IOObjectRelease(it);
    if (valid) {
        int mount_count = 0;
        struct statfs *mounts = count ? snapshot_mounts(&mount_count) : NULL;
        for (size_t i = 0; i < count; ++i) {
            if (rows[i].disk[0] && mounts) {
                populate_volume_label(rows[i].disk, mounts, mount_count,
                                      rows[i].volume_label, sizeof rows[i].volume_label);
            }
            add(context, &rows[i]);
        }
        free(mounts);
    }
    free(rows);
    return valid;
}

// Only a registry selector can start without an IOMedia ID. A cold drive or a
// freshly reopened registry session may publish its first media during startup.
// Once a nonzero ID is observed, removal and replacement are errors.
bool uvrip_mmc_pin_media(uint64_t *pinned, uint64_t current, bool allow_first) {
    if (!*pinned && allow_first) *pinned = current;
    return *pinned == current;
}

// Obtaining exclusive access quiesces the kernel optical driver. It can
// withdraw the IOMedia child immediately or asynchronously on a later command
// while exclusive access is held. Never rebind the session to a new registry
// entry when the kernel starts publishing media again.
bool uvrip_mmc_check_media(uint64_t *pinned, uint64_t current, bool allow_first,
                           bool exclusive, bool *quiesced) {
    if (exclusive && *pinned && !current && !allow_first) *quiesced = true;
    if (*quiesced) return current == 0;
    return uvrip_mmc_pin_media(pinned, current, allow_first);
}

static bool check_session_internal(MmcHandle *h, bool require_authoring) {
    uint64_t service_id = 0, media_id = 0;
    if (!IORegistryEntryInPlane(h->service, kIOServicePlane)) return false;
    if (IORegistryEntryGetRegistryEntryID(h->service, &service_id) != KERN_SUCCESS ||
        service_id != h->service_id)
        return false;
    if (require_authoring ? !authoring(h->service) : !optical_service(h->service))
        return false;
    if (!current_media(h->service, &media_id, NULL))
        return false;
    bool allow_first = h->allow_start || (h->allow_republish && h->media_id == 0);
    return uvrip_mmc_check_media(&h->media_id, media_id, allow_first, h->exclusive,
                                 &h->media_quiesced);
}

static bool check_session(MmcHandle *h) {
    return check_session_internal(h, true);
}

void uvrip_mmc_close(MmcHandle *h) {
    if (!h) return;
    if (h->exclusive) (*h->dev)->ReleaseExclusiveAccess(h->dev);
    if (h->dev) (*h->dev)->Release(h->dev);
    if (h->claimed && h->disk) DADiskUnclaim(h->disk);
    if (h->disk) CFRelease(h->disk);
    if (h->session) CFRelease(h->session);
    if (h->mmc) (*h->mmc)->Release(h->mmc);
    if (h->plugin) IODestroyPlugInInterface(h->plugin);
    if (h->service) IOObjectRelease(h->service);
    free(h);
}

static const char *select_service(const char *target, int kind, bool require_authoring,
                                  MmcHandle *h, int *err_out) {
    set_err(err_out, 0);
    h->is_registry = (kind == 0);
    if (kind == 0) {
        // Rust validates a nonzero registry ID before crossing the FFI boundary.
        uint64_t registry_id = strtoull(target, NULL, 16);
        CFMutableDictionaryRef match = IORegistryEntryIDMatching(registry_id);
        if (!match) {
            set_err(err_out, EIO);
            return "cannot match optical registry ID";
        }
        h->service = IOServiceGetMatchingService(kIOMainPortDefault, match);
        if (!h->service || !IORegistryEntryInPlane(h->service, kIOServicePlane)) {
            set_err(err_out, ENOENT);
            return "optical drive is no longer connected";
        }
        if (!optical_service(h->service)) {
            set_err(err_out, EINVAL);
            return "target is not an optical drive";
        }
        if (require_authoring && !authoring(h->service)) {
            set_err(err_out, ENOTSUP);
            return "optical drive does not support SCSI task authoring";
        }
        if (!current_media(h->service, &h->media_id, NULL)) {
            set_err(err_out, EIO);
            return "cannot pin optical media";
        }
    } else {
        io_service_t node = IO_OBJECT_NULL;
        int error = kind == 1 ? whole_media(target, false, &node) : mounted_media(target, &node);
        if (error) {
            set_err(err_out, error == ENODEV ? ENOENT : error);
            return "cannot resolve the selected optical media";
        }
        if (!node) {
            set_err(err_out, EINVAL);
            return "target is not a whole optical disk or optical mount";
        }
        if (IORegistryEntryGetRegistryEntryID(node, &h->media_id) != KERN_SUCCESS || !h->media_id) {
            IOObjectRelease(node);
            set_err(err_out, EIO);
            return "cannot identify optical media";
        }
        h->service = climb_optical_service(node);
        if (!h->service) {
            set_err(err_out, EINVAL);
            return "cannot identify optical service";
        }
        if (require_authoring && !authoring(h->service)) {
            set_err(err_out, ENOTSUP);
            return "optical drive does not support SCSI task authoring";
        }
    }
    if (IORegistryEntryGetRegistryEntryID(h->service, &h->service_id) != KERN_SUCCESS ||
        !h->service_id || !check_session_internal(h, require_authoring)) {
        set_err(err_out, EIO);
        return "drive or media changed during discovery";
    }
    return NULL;
}

// A lookup only borrows the service. No plugin or exclusive access is required.
uint64_t uvrip_mmc_registry_id(const char *target, int kind, uint64_t *media_id, int *err_out) {
    MmcHandle session = {0};
    const char *error = select_service(target, kind, false, &session, err_out);
    if (session.service) IOObjectRelease(session.service);
    if (error) return 0;
    *media_id = session.media_id;
    return session.service_id;
}

uint64_t uvrip_mmc_service_id(const MmcHandle *h) {
    return h ? h->service_id : 0;
}

// Character and block device nodes commonly report a zero st_size on macOS.
int uvrip_media_geometry(int fd, uint64_t *blocks, uint32_t *size) {
    if (ioctl(fd, DKIOCGETBLOCKSIZE, size) || ioctl(fd, DKIOCGETBLOCKCOUNT, blocks))
        return errno;
    return 0;
}

int uvrip_lock_file(const char *path, int *err_out) {
    set_err(err_out, 0);
    int fd;
    do {
        fd = open(path, O_CREAT | O_RDONLY | O_CLOEXEC, 0600);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        set_err(err_out, errno);
        return -1;
    }
    int rc;
    do {
        rc = flock(fd, LOCK_EX | LOCK_NB);
    } while (rc != 0 && errno == EINTR);
    if (rc != 0) {
        int err = errno;
        close(fd);
        set_err(err_out, err);
        return -1;
    }
    return fd;
}

static bool read_u64_property(io_service_t service, CFStringRef key, uint64_t *out) {
    CFTypeRef prop = IORegistryEntrySearchCFProperty(
        service, kIOServicePlane, key, NULL,
        kIORegistryIterateRecursively | kIORegistryIterateParents);
    if (!prop) return false;
    bool ok = false;
    if (CFGetTypeID(prop) == CFNumberGetTypeID()) {
        int64_t val = 0;
        if (CFNumberGetValue((CFNumberRef)prop, kCFNumberSInt64Type, &val) && val > 0) {
            *out = (uint64_t)val;
            ok = true;
        }
    }
    CFRelease(prop);
    return ok;
}

bool uvrip_mmc_adapter_limits(const MmcHandle *h, uint64_t *max_bytes, uint64_t *max_segs,
                              uint64_t *max_seg_bytes, uint64_t *page_size) {
    if (!h || !h->service) return false;
    long ps = sysconf(_SC_PAGESIZE);
    if (ps <= 0) return false;
    *page_size = (uint64_t)ps;
    uint64_t mb = 0, ms = 0, msb = 0;
    bool has_mb = read_u64_property(h->service, CFSTR("IOMaximumByteCountRead"), &mb);
    bool has_ms = read_u64_property(h->service, CFSTR("IOMaximumSegmentCountRead"), &ms);
    bool has_msb = read_u64_property(h->service, CFSTR("IOMaximumSegmentByteCountRead"), &msb);
    if (!has_mb && !has_ms && !has_msb) return false;
    *max_bytes = has_mb ? mb : UINT64_MAX;
    *max_segs = has_ms ? ms : UINT64_MAX;
    *max_seg_bytes = has_msb ? msb : UINT64_MAX;
    return true;
}

const char *uvrip_mmc_open(const char *target, int kind, bool allow_start,
                           MmcHandle **out, bool *has_media, int *err_out) {
    set_err(err_out, 0);
    MmcHandle *h = calloc(1, sizeof *h);
    if (!h) {
        set_err(err_out, EIO);
        return "cannot allocate optical session";
    }
    h->allow_start = allow_start;
    const char *error = select_service(target, kind, true, h, err_out);
    if (error) goto fail;
    SInt32 score = 0;
    IOReturn kr = IOCreatePlugInInterfaceForService(
        h->service, kIOMMCDeviceUserClientTypeID, kIOCFPlugInInterfaceID, &h->plugin, &score);
    if (kr != kIOReturnSuccess || !h->plugin) {
        set_err(err_out, kr != kIOReturnSuccess ? ioreturn_to_errno(kr) : EIO);
        error = "cannot open nonexclusive MMC plugin";
        goto fail;
    }
    if ((*h->plugin)->QueryInterface(h->plugin, CFUUIDGetUUIDBytes(kIOMMCDeviceInterfaceID),
                                      (LPVOID *)&h->mmc) != S_OK || !h->mmc) {
        set_err(err_out, ENOTSUP);
        error = "nonexclusive MMC interface unavailable";
        goto fail;
    }
    *has_media = h->media_id != 0;
    *out = h;
    return NULL;
fail:
    uvrip_mmc_close(h);
    return error;
}

typedef struct {
    bool done;
    DAReturn status;
} Arbitration;

static void completed(DADiskRef disk, DADissenterRef dissenter, void *context) {
    (void)disk;
    Arbitration *op = context;
    op->status = dissenter ? DADissenterGetStatus(dissenter) : kDAReturnSuccess;
    op->done = true;
}

// Schedule only on this thread, in a private mode, and detach before the
// callback context goes out of scope. A timeout aborts the entire open.
uint32_t uvrip_mmc_arbitrate(MmcHandle *h, bool claim, uint64_t timeout_ms) {
    if (!check_session(h) || !h->media_id || h->allow_start) return kDAReturnNotFound;
    if (!claim) {
        if (h->claimed && h->disk) {
            DADiskUnclaim(h->disk);
            h->claimed = false;
        }
        if (h->disk) {
            CFRelease(h->disk);
            h->disk = NULL;
        }
        if (h->session) {
            CFRelease(h->session);
            h->session = NULL;
        }
        CFMutableDictionaryRef match = IORegistryEntryIDMatching(h->media_id);
        if (!match) return kDAReturnNoResources;
        io_service_t media = IOServiceGetMatchingService(kIOMainPortDefault, match);
        if (!media) return kDAReturnNotFound;
        h->session = DASessionCreate(NULL);
        if (h->session) h->disk = DADiskCreateFromIOMedia(NULL, h->session, media);
        IOObjectRelease(media);
    }
    if (!h->session || !h->disk) return kDAReturnNoResources;
    CFRunLoopRef loop = CFRunLoopGetCurrent();
    CFStringRef mode = CFSTR("uvrip.disk-arbitration");
    DASessionScheduleWithRunLoop(h->session, loop, mode);
    Arbitration op = {0};
    if (claim)
        DADiskClaim(h->disk, kDADiskClaimOptionDefault, NULL, NULL, completed, &op);
    else
        DADiskUnmount(h->disk, kDADiskUnmountOptionWhole, completed, &op);
    CFAbsoluteTime until = CFAbsoluteTimeGetCurrent() + (double)timeout_ms / 1000;
    while (!op.done) {
        CFTimeInterval left = until - CFAbsoluteTimeGetCurrent();
        if (left <= 0 || CFRunLoopRunInMode(mode, left, true) != kCFRunLoopRunHandledSource)
            break;
    }
    DASessionUnscheduleFromRunLoop(h->session, loop, mode);
    if (!op.done) return kIOReturnTimeout;
    if (claim && !op.status) h->claimed = true;
    if (!claim && op.status == kDAReturnNotMounted) return 0;
    return op.status;
}

uint32_t uvrip_mmc_exclusive(MmcHandle *h) {
    if (h->is_registry && !h->allow_start && h->media_id == 0) h->allow_republish = true;
    if (!check_session(h) || (h->allow_start && h->media_id)) return kIOReturnNoDevice;
    if (!h->dev) h->dev = (*h->mmc)->GetSCSITaskDeviceInterface(h->mmc);
    if (!h->dev) return kIOReturnUnsupported;
    IOReturn result = (*h->dev)->ObtainExclusiveAccess(h->dev);
    if (result != kIOReturnSuccess) return result;
    h->exclusive = true;
    if (!check_session(h) || (h->allow_start && h->media_id)) {
        (*h->dev)->ReleaseExclusiveAccess(h->dev);
        h->exclusive = false;
        return kIOReturnNoDevice;
    }
    h->allow_republish = false;
    return 0;
}

static bool is_optical_inquiry(const SCSICmd_INQUIRY_StandardData *data) {
    return data->PERIPHERAL_DEVICE_TYPE == 5 && data->ADDITIONAL_LENGTH >= 31;
}

static const char *execute_task(MmcHandle *h, Task *in, Reply *out,
                                SCSITaskStatus *status, SCSI_Sense_Data *sense) {
    static const uint8_t start[] = {0x1b, 0, 0, 0, 1, 0};
    if (h->allow_start && (h->media_id || in->len || in->cdb_len != sizeof start ||
                           memcmp(in->cdb, start, sizeof start))) return "invalid START request";
    memset(out->sense, 0, sizeof out->sense);
    out->sense_len = 0;
    SCSITaskInterface **task = (*h->dev)->CreateSCSITask(h->dev);
    if (!task) return "cannot create macOS SCSI task";
    const char *error = NULL;
    SCSITaskSGElement range = {0};
    UInt8 direction = kSCSIDataTransfer_NoDataTransfer;
    if (in->len) {
        range.address = (uintptr_t)in->data;
        range.length = in->len;
        direction = in->write ? kSCSIDataTransfer_FromInitiatorToTarget
                              : kSCSIDataTransfer_FromTargetToInitiator;
    }
    UInt64 transferred = UINT64_MAX;
    SCSIServiceResponse response = kSCSIServiceResponse_Request_In_Process;
    if ((*task)->SetCommandDescriptorBlock(task, in->cdb, in->cdb_len) != kIOReturnSuccess ||
        (*task)->SetScatterGatherEntries(task, &range, in->len ? 1 : 0, in->len, direction)
            != kIOReturnSuccess ||
        (*task)->SetTimeoutDuration(task, in->timeout_ms) != kIOReturnSuccess) {
        error = "cannot configure macOS SCSI task";
    } else {
        bool custom_sense =
            (*task)->SetAutoSenseDataBuffer(task, (SCSI_Sense_Data *)out->sense,
                                            (UInt8)sizeof(out->sense)) == kIOReturnSuccess;
        // Never resubmit a command whose outcome may be unknown.
        if (custom_sense) {
            out->result = (*task)->ExecuteTaskSync(task, NULL, status, &transferred);
        } else {
            out->result = (*task)->ExecuteTaskSync(task, sense, status, &transferred);
        }
        if (out->result == kIOReturnSuccess) {
            if ((*task)->GetSCSIServiceResponse(task, &response) != kIOReturnSuccess) {
                if (!check_session(h)) out->result = kIOReturnNoDevice;
                else error = "cannot read macOS SCSI service response";
            } else if (response != kSCSIServiceResponse_TASK_COMPLETE) {
                if (response == kSCSIServiceResponse_SERVICE_DELIVERY_OR_TARGET_FAILURE) {
                    switch (*status) {
                        case kSCSITaskStatus_TaskTimeoutOccurred:
                        case kSCSITaskStatus_ProtocolTimeoutOccurred:
                            out->result = kIOReturnTimeout;
                            break;
                        case kSCSITaskStatus_DeviceNotPresent:
                        case kSCSITaskStatus_DeviceNotResponding:
                        case kSCSITaskStatus_DeliveryFailure:
                            out->result = kIOReturnNoDevice;
                            break;
                        default:
                            if (!check_session(h)) out->result = kIOReturnNoDevice;
                            else error = "incomplete macOS SCSI task";
                            break;
                    }
                } else if (!check_session(h)) {
                    out->result = kIOReturnNoDevice;
                } else {
                    error = "incomplete macOS SCSI task";
                }
            }
        }
        out->transferred = transferred;
        if (out->result == kIOReturnSuccess && !error &&
            *status == kSCSITaskStatus_CHECK_CONDITION) {
            if (custom_sense) {
                out->sense_len = out->sense[0] != 0 ? (uint8_t)sizeof(out->sense) : 0;
            } else {
                const uint8_t *raw = (const uint8_t *)sense;
                if (raw[0] != 0) {
                    memcpy(out->sense, sense, sizeof *sense);
                    out->sense_len = (uint8_t)sizeof *sense;
                }
            }
        } else {
            memset(out->sense, 0, sizeof out->sense);
            out->sense_len = 0;
        }
    }
    (*task)->Release(task);
    return error;
}

static const char *query_mmc(MmcHandle *h, Task *in, Reply *out,
                             SCSITaskStatus *status, SCSI_Sense_Data *sense) {
    MMCDeviceInterface **mmc = h->mmc;
    out->mmc = true;
    memset(out->sense, 0, sizeof out->sense);
    out->sense_len = 0;
    switch (in->cdb[0]) {
        case 0x12: {
            SCSICmd_INQUIRY_StandardData data = {0};
            out->result = (*mmc)->Inquiry(mmc, &data, sizeof data, status, sense);
            if (out->result == kIOReturnSuccess && *status == kSCSITaskStatus_GOOD) {
                if (!is_optical_inquiry(&data)) return "INQUIRY did not confirm optical device";
                if (in->len) memcpy(in->data, &data, in->len < sizeof data ? in->len : sizeof data);
            }
            break;
        }
        case 0:
            out->result = (*mmc)->TestUnitReady(mmc, status, sense);
            break;
        case 0x46: {
            uint16_t feature = (uint16_t)in->cdb[2] << 8 | in->cdb[3];
            if (in->len < 8 || in->len > UINT16_MAX) return "invalid configuration buffer size";
            // An unwritten tail must not resemble a valid NUL-terminated feature.
            memset(in->data, 0xff, in->len);
            out->result = (*mmc)->GetConfiguration(mmc, in->cdb[1], feature, in->data,
                                                   (uint16_t)in->len, status, sense);
            break;
        }
        default: return "unsupported nonexclusive MMC operation";
    }
    if (out->result == kIOReturnSuccess && *status == kSCSITaskStatus_CHECK_CONDITION) {
        const uint8_t *raw = (const uint8_t *)sense;
        if (raw[0] != 0) {
            memcpy(out->sense, sense, sizeof *sense);
            out->sense_len = (uint8_t)sizeof *sense;
        }
    }
    return NULL;
}

const char *uvrip_mmc_execute(MmcHandle *h, Task *in, Reply *out) {
    if (!in->cdb_len || in->cdb_len > sizeof in->cdb || !in->timeout_ms || in->timeout_ms > 120000)
        return "invalid macOS SCSI request";
    if (!check_session(h)) {
        out->result = kIOReturnNoDevice;
        return NULL;
    }
    SCSITaskStatus status = kSCSITaskStatus_No_Status;
    SCSI_Sense_Data sense = {0};
    const char *error = h->exclusive ? execute_task(h, in, out, &status, &sense)
                                    : query_mmc(h, in, out, &status, &sense);
    if (error) return error;
    out->status = status;
    if ((out->result == (uint32_t)kIOReturnSuccess || out->result == (uint32_t)kIOReturnTimeout) &&
        !check_session(h)) {
        out->result = kIOReturnNoDevice;
        return NULL;
    }
    // Check the actual device type before trusting any extended INQUIRY.
    if (h->exclusive && in->cdb[0] == 0x12 && !in->cdb[1] && !in->write &&
        !out->result && status == kSCSITaskStatus_GOOD &&
        in->len >= sizeof(SCSICmd_INQUIRY_StandardData) &&
        out->transferred >= sizeof(SCSICmd_INQUIRY_StandardData)) {
        SCSICmd_INQUIRY_StandardData data;
        memcpy(&data, in->data, sizeof data);
        if (!is_optical_inquiry(&data)) return "INQUIRY did not confirm optical device";
    }
    return NULL;
}
