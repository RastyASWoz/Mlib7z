/* Independent fixture utility using external ntfs-3g, never linked into Mlib7z.
 * Opens only a mkntfs-generated regular image file; no OS filesystem mount. */
#include <dirent.h>
#include <errno.h>
#include <locale.h>
#include <ntfs-3g/attrib.h>
#include <ntfs-3g/dir.h>
#include <ntfs-3g/inode.h>
#include <ntfs-3g/unistr.h>
#include <ntfs-3g/volume.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>

static void require(int ok, const char* what) {
    if (!ok) {
        perror(what);
        exit(1);
    }
}
static void timestamp(ntfs_inode* ni) {
    ntfs_time value = cpu_to_sle64((1600000000LL + 11644473600LL) * 10000000LL);
    ni->creation_time = ni->last_data_change_time = ni->last_mft_change_time = ni->last_access_time = value;
    NInoFileNameSetDirty(ni);
    ntfs_inode_mark_dirty(ni);
}
static void populate(ntfs_inode* parent, const char* path) {
    struct dirent** entries;
    int count = scandir(path, &entries, NULL, alphasort);
    require(count >= 0, "scandir");
    for (int i = 0; i < count; ++i) {
        const char* name = entries[i]->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) {
            free(entries[i]);
            continue;
        }
        char source[4096];
        snprintf(source, sizeof(source), "%s/%s", path, name);
        struct stat info;
        require(!stat(source, &info), "stat");
        ntfschar* unicode = NULL;
        int length = ntfs_mbstoucs(name, &unicode);
        require(length > 0 && length < 256, "unicode");
        ntfs_inode* inode =
            ntfs_create(parent, const_cpu_to_le32(0), unicode, (u8)length, S_ISDIR(info.st_mode) ? S_IFDIR : S_IFREG);
        require(inode != NULL, "create");
        free(unicode);
        if (S_ISDIR(info.st_mode))
            populate(inode, source);
        else {
            FILE* input = fopen(source, "rb");
            require(input != NULL, "fopen");
            ntfs_attr* attribute = ntfs_attr_open(inode, AT_DATA, AT_UNNAMED, 0);
            require(attribute != NULL, "data attribute");
            int sparse = !strcmp(name, "sparse.bin") && !(inode->flags & FILE_ATTR_COMPRESSED);
            if (sparse) {
                require(!ntfs_attr_truncate(attribute, 1048597), "truncate sparse");
                const char text[] = "sparse island\n";
                require(ntfs_attr_pwrite(attribute, 524288, sizeof(text) - 1, text) == sizeof(text) - 1,
                        "sparse write");
            } else {
                unsigned char bytes[65536];
                s64 offset = 0;
                size_t size;
                while ((size = fread(bytes, 1, sizeof(bytes), input))) {
                    require(ntfs_attr_pwrite(attribute, offset, size, bytes) == (s64)size, "write");
                    offset += size;
                }
            }
            require(!ntfs_attr_pclose(attribute), "finish data");
            if (sparse)
                require(!ntfs_attr_truncate(attribute, 1048597), "extend after flush");
            ntfs_attr_close(attribute);
            fclose(input);
        }
        timestamp(inode);
        require(!ntfs_inode_close_in_dir(inode, parent), "close inode in directory");
        free(entries[i]);
    }
    free(entries);
    timestamp(parent);
}
int main(int argc, char** argv) {
    if (argc == 4 && !strcmp(argv[1], "--raw")) {
        ntfs_volume* volume = ntfs_mount(argv[2], NTFS_MNT_RDONLY);
        require(volume != NULL, "read volume");
        ntfs_inode* inode = ntfs_pathname_to_inode(volume, NULL, argv[3]);
        require(inode != NULL, "read inode");
        ntfs_attr* attribute = ntfs_attr_open(inode, AT_DATA, AT_UNNAMED, 0);
        require(attribute != NULL, "read data");
        unsigned char bytes[65536];
        s64 offset = 0;
        while (offset < attribute->data_size) {
            s64 size = attribute->data_size - offset;
            if (size > sizeof(bytes))
                size = sizeof(bytes);
            s64 got = ntfs_attr_pread(attribute, offset, size, bytes);
            require(got > 0, "pread");
            require(fwrite(bytes, 1, got, stdout) == (size_t)got, "stdout");
            offset += got;
        }
        ntfs_attr_close(attribute);
        require(!ntfs_inode_close(inode), "close read inode");
        require(!ntfs_umount(volume, 0), "close read volume");
        return 0;
    }
    require(argc == 3, "image and source required");
    struct stat info;
    require(!stat(argv[1], &info) && S_ISREG(info.st_mode), "regular image required");
    setlocale(LC_ALL, "C.UTF-8");
    ntfs_volume* volume = ntfs_mount(argv[1], NTFS_MNT_NONE);
    require(volume != NULL, "open volume");
    ntfs_inode* root = ntfs_inode_open(volume, 5);
    require(root != NULL, "root");
    populate(root, argv[2]);
    ntfs_inode* large = ntfs_pathname_to_inode(volume, NULL, "/large.bin");
    require(large != NULL, "large inode");
    ntfschar* name = NULL;
    int length = ntfs_mbstoucs("hardlink.bin", &name);
    require(!ntfs_link(large, root, name, (u8)length), "hardlink");
    free(name);
    ntfschar* stream = NULL;
    length = ntfs_mbstoucs("notes", &stream);
    const char text[] = "named NTFS stream\n";
    require(!ntfs_attr_add(large, AT_DATA, stream, (u8)length, (const u8*)text, sizeof(text) - 1), "named data");
    free(stream);
    timestamp(large);
    require(!ntfs_inode_close_in_dir(large, root), "close large");
    large = ntfs_pathname_to_inode(volume, NULL, "/large.bin");
    require(large != NULL, "reopen large");
    for (int i = 0; i < 20; ++i) {
        char stream_name[32], content[48];
        snprintf(stream_name, sizeof(stream_name), "extra-%02d", i);
        snprintf(content, sizeof(content), "NTFS extra stream %02d\n", i);
        stream = NULL;
        length = ntfs_mbstoucs(stream_name, &stream);
        require(!ntfs_attr_add(large, AT_DATA, stream, (u8)length, (const u8*)content, strlen(content)),
                "extension stream");
        free(stream);
    }
    timestamp(large);
    require(!ntfs_inode_close_in_dir(large, root), "close extended large");
    timestamp(root);
    require(!ntfs_inode_close(root), "close root");
    require(!ntfs_umount(volume, 0), "close volume");
    return 0;
}
