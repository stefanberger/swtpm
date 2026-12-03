#include "config.h"

#define _GNU_SOURCE
#include <stdlib.h>
#include <string.h>

#include <libtpms/tpm_error.h>
#include <libtpms/tpm_nvfilename.h>

#include "compiler_dependencies.h"
#include "sys_dependencies.h"
#include "swtpm.h"
#include "swtpm_debug.h"
#include "swtpm_nvstore.h"
#include "swtpm_nvstore_linear.h"
#include "tpmstate.h"
#include "logging.h"
#include "utils.h"

static void SWTPM_NVRAM_Cleanup_Linear(void);

static struct {
    TPM_BOOL      initialized;
    char          *loaded_uri;
    struct nvram_linear_store_ops *ops;

    unsigned char *data;
    uint32_t      length;
    struct nvram_linear_hdr *hdr; /* points into *data */
} state;

/*
    Attempts to flush the header of the linear state, if required by the store.
*/
static TPM_RESULT
SWTPM_NVRAM_Linear_FlushHeader(const char* uri)
{
    if (state.ops->flush) {
        return state.ops->flush(uri, 0, le16toh(state.hdr->hdrsize));
    }
    return 0;
}

/*
    Attempts a resize and ensures that state is updated correctly and the given
    new_size could actually be reached.
*/
static TPM_RESULT
SWTPM_NVRAM_Linear_SafeResize(const char* uri, uint32_t new_size)
{
    TPM_RESULT rc = 0;
    uint32_t result;

    if (!state.ops->resize) {
        return new_size < state.length ? 0 : TPM_SIZE;
    }

    rc = state.ops->resize(uri, &state.data, &result, new_size);
    if (rc) {
        return rc;
    }

    /* base address might have changed, update pointers */
    state.hdr = (struct nvram_linear_hdr*)state.data;
    state.length = result;

    if (result < new_size) {
        return TPM_SIZE;
    }

    return 0;
}

#define FILE_NR_INVALID 0xffffffff

/*
    Returns the offset into the state.hdr.files array given a TPM state name and
    number. Will be FILE_NR_INVALID if out of bounds or unknown name.
*/
static uint32_t
SWTPM_NVRAM_Linear_GetFileNr(const char *name)
{
    uint32_t rc = 0;

    if (strcmp(name, TPM_PERMANENT_ALL_NAME) == 0) {
        /* rc += 0; */
    } else if (strcmp(name, TPM_VOLATILESTATE_NAME) == 0) {
        rc += 1;
    } else if (strcmp(name, TPM_SAVESTATE_NAME) == 0) {
        rc += 2;
    } else {
        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_Linear_GetFileOffset: Unknown name '%s'\n",
                  name);
        return FILE_NR_INVALID;
    }
    if (rc >= SWTPM_NVSTORE_LINEAR_MAX_STATES) {
        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_Linear_GetFileOffset: File limit exceeded: %d\n",
                  rc);
        return FILE_NR_INVALID;
    }
    return rc;
}

/*
    Allocate a new file entry in the linear address space of state.data.
    The new file will be placed at the end.

    Importantly, this may perform a resize, so pointers into state.data or
    state.hdr must not be kept over this function call.
*/
static TPM_RESULT
SWTPM_NVRAM_Linear_AllocFile(const char *uri, uint32_t file_nr, uint32_t size)
{
    TPM_RESULT rc = 0;
    struct nvram_linear_hdr_file *file;
    uint32_t new_offset = le16toh(state.hdr->hdrsize);
    uint32_t new_size;
    uint32_t cur_end;
    uint32_t i;
    uint32_t section_size = size;

    if (section_size == 0 || section_size > (UINT32_MAX / 2) + 1) {
        /* size 0 has nothing to round; a size this large can't be rounded
           up to the next power of 2 without overflowing */
        return TPM_SIZE;
    }
    ROUND_TO_NEXT_POWER_OF_2_32(section_size);

    /* find end of current last file */
    for (i = 0; i < SWTPM_NVSTORE_LINEAR_MAX_STATES; i++) {
        file = &state.hdr->files[i];
        if (!file->offset) {
            continue;
        }

        if (__builtin_add_overflow(le32toh(file->offset),
                                   le32toh(file->section_length), &cur_end)) {
            /* a slot with an inconsistent offset/section_length made it
               into the header (e.g. via a bug elsewhere); don't propagate
               the corruption into a new allocation */
            return TPM_FAIL;
        }
        if (cur_end > new_offset) {
            new_offset = cur_end;
        }
    }

    if (__builtin_add_overflow(new_offset, section_size, &new_size)) {
        return TPM_SIZE;
    }
    rc = SWTPM_NVRAM_Linear_SafeResize(uri, new_size);
    if (rc) {
        return rc;
    }

    file = &state.hdr->files[file_nr];
    file->section_length = htole32(section_size);
    file->data_length = htole32(size);
    file->offset = htole32(new_offset);

    TPM_DEBUG("SWTPM_NVRAM_Linear_AllocFile: allocated file %d @ %d "
              "(len=%d section=%d)\n",
              file_nr, new_offset, size, section_size);

    return 0;
}

/*
    Deallocate a file from state.data. It's entry in state.hdr will be zeroed,
    and the file length adjusted accordingly (if 'resize' is TRUE).
    If the file was not at the end, any following files will be moved forward,
    as to not leave any holes. This simplifies the allocator strategy, since it
    allows new files to always be placed at the end.

    If resize is true, this may perform a resize, so pointers into state.data or
    state.hdr must not be kept over this function call.
*/
static TPM_RESULT
SWTPM_NVRAM_Linear_RemoveFile(const char *uri,
                              uint32_t file_nr,
                              TPM_BOOL resize)
{
    TPM_RESULT rc = 0;
    uint32_t next_offset = 0xffffffff;
    uint32_t state_end = 0;
    uint32_t move_distance = 0;
    uint32_t new_len;
    uint32_t i, cur_offset, cur_end;
    struct nvram_linear_hdr_file *file;
    struct nvram_linear_hdr_file old_file = state.hdr->files[file_nr];

    if (old_file.offset == 0) {
        return 0;
    }

    if (le32toh(old_file.offset) < sizeof(struct nvram_linear_hdr) ||
        __builtin_add_overflow(le32toh(old_file.offset),
                               le32toh(old_file.section_length), &cur_end) ||
        cur_end > state.length) {
        /* the slot being removed is itself inconsistent with the mapped
           store: an offset inside the header would make the memmove
           below overwrite header data, and an oversized section_length
           would underflow the "new_len = state.length - section_length"
           computation below into requesting a near-UINT32_MAX resize */
        return TPM_FAIL;
    }

    TPM_DEBUG("SWTPM_NVRAM_Linear_RemoveFile: removing filenr %d (resize=%d)\n",
              file_nr, resize);

    /*
     * First pass (read-only): find the offset of the file right after the
     * one being removed and the end of the region in use, and validate
     * that every affected slot is arithmetically consistent -- all before
     * mutating any header field. Bailing out partway through a mutating
     * pass would leave some slots' offsets shifted and others not, with
     * the data not yet moved to match either -- a corrupted, inconsistent
     * header that a later store could act on.
     */
    for (i = 0; i < SWTPM_NVSTORE_LINEAR_MAX_STATES; i++) {
        file = &state.hdr->files[i];
        if (!file->offset || i == file_nr) {
            continue;
        }

        cur_offset = le32toh(file->offset);
        if (cur_offset > le32toh(old_file.offset)) {
            if (cur_offset < next_offset) {
                next_offset = cur_offset;
            }
            if (__builtin_add_overflow(cur_offset,
                                       le32toh(file->section_length),
                                       &cur_end)) {
                return TPM_FAIL;
            }
            if (cur_end > state_end) {
                state_end = cur_end;
            }
        }
    }

    if (next_offset != 0xffffffff) {
        if (next_offset > state_end || state_end > state.length) {
            /* the header we just walked is inconsistent with the mapped
               store size; refuse to move data around based on it */
            return TPM_FAIL;
        }
        if (next_offset - le32toh(old_file.offset) <
            le32toh(old_file.section_length)) {
            /* a later slot starts inside the removed slot's own section --
               only rejected as an overlap by ValidateFiles() at prepare
               time, not re-checked here. If allowed through, move_distance
               below would be smaller than old_file.section_length, so the
               resize's new_len = state.length - old_file.section_length
               would shrink the store below where the compacted data
               actually ends, truncating a valid slot */
            return TPM_FAIL;
        }
        /*
         * Use the actual gap between the removed slot and the next one,
         * not old_file.section_length, to shift both the data and every
         * later slot's recorded offset by the same amount. ValidateFiles
         * rejects overlapping slots but not gapped (non-overlapping but
         * non-contiguous) ones; if a gap exists here, moving the data by
         * next_offset - old_file.offset while adjusting offsets by only
         * section_length (or vice versa) would desynchronize a later
         * slot's recorded offset from where its data actually ends up.
         * next_offset is the minimum of all qualifying cur_offset values
         * above, so cur_offset - move_distance below can never underflow.
         */
        move_distance = next_offset - le32toh(old_file.offset);
    }

    /* second pass: everything above validated, now apply the changes */
    for (i = 0; i < SWTPM_NVSTORE_LINEAR_MAX_STATES; i++) {
        file = &state.hdr->files[i];
        if (!file->offset || i == file_nr) {
            continue;
        }

        cur_offset = le32toh(file->offset);
        if (cur_offset > le32toh(old_file.offset)) {
            file->offset = htole32(cur_offset - move_distance);
        }
    }

    state.hdr->files[file_nr].offset = 0;
    state.hdr->files[file_nr].data_length = 0;
    state.hdr->files[file_nr].section_length = 0;

    if (next_offset != 0xffffffff) {
        TPM_DEBUG("SWTPM_NVRAM_Linear_RemoveFile: compacting\n");
        /* if we weren't the end, compact by moving following files forward */
        memmove(state.data + le32toh(old_file.offset),
                state.data + next_offset,
                state_end - next_offset);
    }

    if (resize) {
        new_len = state.length - le32toh(old_file.section_length);
        rc = SWTPM_NVRAM_Linear_SafeResize(uri, new_len);
        if (rc == 0) {
            state.length = new_len;
        }
    }

    return rc;
}

/*
    Validates every file slot's offset/data_length/section_length in the
    loaded header against the actual size of the mapped store.

    The header is untrusted input (it comes from the on-disk/mmap'd state
    file, which may be corrupted or maliciously crafted, e.g. when the
    backend-uri points at shared/attacker-influenced storage). Every
    consumer of file->offset/data_length/section_length
    (SWTPM_NVRAM_LoadData_Linear, SWTPM_NVRAM_StoreData_Linear) relies on
    these fields being consistent with the store's real size; validating
    them once here, with overflow-safe arithmetic, avoids having each
    caller re-derive (or, in the store path, omit) that trust boundary
    check itself.
*/
static TPM_RESULT
SWTPM_NVRAM_Linear_ValidateFiles(void)
{
    unsigned int i, j;
    uint32_t offset[SWTPM_NVSTORE_LINEAR_MAX_STATES];
    uint32_t end[SWTPM_NVSTORE_LINEAR_MAX_STATES];
    TPM_BOOL allocated[SWTPM_NVSTORE_LINEAR_MAX_STATES];
    uint32_t data_length, section_length;
    uint16_t hdrsize;

    /*
     * hdrsize is untrusted (read from the on-disk header) and is later
     * trusted as-is by SWTPM_NVRAM_Linear_AllocFile() as the baseline
     * offset for newly allocated slots, and by SWTPM_NVRAM_Linear_FlushHeader()
     * as the number of header bytes to flush. A too-small hdrsize would let
     * AllocFile place a new slot's data inside the real header (there is
     * no other check on freshly-allocated slots, since ValidateFiles only
     * runs once at prepare time against the header found on disk). This
     * format has no header versioning that would call for anything other
     * than the current fixed header size, so require an exact match.
     */
    hdrsize = le16toh(state.hdr->hdrsize);
    if (hdrsize != sizeof(struct nvram_linear_hdr)) {
        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_Linear_ValidateFiles: Corrupt linear NVRAM "
                  "header: hdrsize=%u does not match expected size %zu\n",
                  hdrsize, sizeof(struct nvram_linear_hdr));
        return TPM_FAIL;
    }

    for (i = 0; i < SWTPM_NVSTORE_LINEAR_MAX_STATES; i++) {
        struct nvram_linear_hdr_file *file = &state.hdr->files[i];

        allocated[i] = FALSE;
        offset[i] = le32toh(file->offset);
        if (!offset[i]) {
            /* unallocated slot */
            continue;
        }

        data_length = le32toh(file->data_length);
        section_length = le32toh(file->section_length);

        /* The slot must start after the header (not overlap it) and its
           end (offset + section_length, computed overflow-safely) must
           not exceed the mapped store. */
        if (offset[i] < sizeof(struct nvram_linear_hdr) ||
            data_length > section_length ||
            __builtin_add_overflow(offset[i], section_length, &end[i]) ||
            end[i] > state.length) {
            logprintf(STDERR_FILENO,
                      "SWTPM_NVRAM_Linear_ValidateFiles: Corrupt linear NVRAM "
                      "header: file[%u] offset=%u data_length=%u "
                      "section_length=%u is inconsistent with store size %u\n",
                      i, offset[i], data_length, section_length, state.length);
            return TPM_FAIL;
        }
        allocated[i] = TRUE;
    }

    /* Reject slots whose [offset, offset + section_length) ranges overlap;
       an attacker-crafted header could otherwise let one file's data alias
       another's, corrupting it on the next store. */
    for (i = 0; i < SWTPM_NVSTORE_LINEAR_MAX_STATES; i++) {
        if (!allocated[i])
            continue;
        for (j = i + 1; j < SWTPM_NVSTORE_LINEAR_MAX_STATES; j++) {
            if (!allocated[j])
                continue;
            if (offset[i] < end[j] && offset[j] < end[i]) {
                logprintf(STDERR_FILENO,
                          "SWTPM_NVRAM_Linear_ValidateFiles: Corrupt linear "
                          "NVRAM header: file[%u] and file[%u] overlap\n",
                          i, j);
                return TPM_FAIL;
            }
        }
    }

    return 0;
}

static TPM_RESULT
SWTPM_NVRAM_Prepare_Linear(const char *uri)
{
    TPM_RESULT rc = 0;

    TPM_DEBUG("SWTPM_NVRAM_Prepare_Linear: uri='%s'\n", uri);

    if (tpmstate_get_make_backup()) {
        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_PrepareLinear: The backup option is not supported with this storage backend\n");
        return TPM_FAIL;
    }

    if (tpmstate_get_do_fsync()) {
        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_PrepareLinear: The fsync option is not supported with this storage backend\n");
        return TPM_FAIL;
    }

    if (state.initialized) {
        if (strcmp(state.loaded_uri, uri) == 0) {
            /* same URI loaded, this is okay, nothing to be done */
            return 0;
        }

        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_PrepareLinear: Cannot prepare twice\n");
        return TPM_FAIL;
    }

    state.loaded_uri = strdup(uri);
    if (!state.loaded_uri) {
        logprintf(STDERR_FILENO,
                  "SWTPM_NVRAM_PrepareLinear: Out of memory\n");
        return TPM_FAIL;
    }

    /* TODO: Parse URI prefixes ("iscsi://", "rbd://", etc...) */
    state.ops = &nvram_linear_file_ops;

    if ((rc = state.ops->open(uri, &state.data, &state.length))) {
        return rc;
    }

    state.hdr = (struct nvram_linear_hdr*)state.data;

    if (le64toh(state.hdr->magic) != SWTPM_NVSTORE_LINEAR_MAGIC) {
        logprintf(STDOUT_FILENO,
                  "Formatting '%s' as new linear NVRAM store\n",
                  uri);

        state.hdr->magic = htole64(SWTPM_NVSTORE_LINEAR_MAGIC);
        state.hdr->version = SWTPM_NVSTORE_LINEAR_VERSION;
        state.hdr->hdrsize = htole16(sizeof(struct nvram_linear_hdr));
        memset(&state.hdr->files, 0, sizeof(state.hdr->files));

        rc = SWTPM_NVRAM_Linear_FlushHeader(uri);
        if (rc) {
            logprintf(STDERR_FILENO,
                      "SWTPM_NVRAM_PrepareLinear: Could not flush header\n");
            SWTPM_NVRAM_Cleanup_Linear();
            return rc;
        }

    } else {
        /* assume valid state found */
        if (state.hdr->version > SWTPM_NVSTORE_LINEAR_VERSION) {
            logprintf(STDERR_FILENO,
                      "SWTPM_NVRAM_PrepareLinear: Unknown format version: %d\n",
                      state.hdr->version);
            SWTPM_NVRAM_Cleanup_Linear();
            return TPM_FAIL;
        }

        rc = SWTPM_NVRAM_Linear_ValidateFiles();
        if (rc) {
            SWTPM_NVRAM_Cleanup_Linear();
            return rc;
        }
    }

    state.initialized = TRUE;
    return rc;
}

static TPM_RESULT
SWTPM_NVRAM_Lock_Linear(const char *backend_uri,
                        unsigned int retries)
{
    return state.ops->lock(backend_uri, retries);
}

static void
SWTPM_NVRAM_Unlock_Linear(void)
{
    state.ops->unlock();
}

static TPM_RESULT
SWTPM_NVRAM_LoadData_Linear(unsigned char **data,
                            uint32_t *length,
                            uint32_t tpm_number SWTPM_ATTR_UNUSED,
                            const char *name,
                            const char *uri SWTPM_ATTR_UNUSED)
{
    uint32_t file_nr;
    uint32_t file_offset;
    uint32_t file_data_len;
    uint32_t file_end;
    struct nvram_linear_hdr_file *file;

    TPM_DEBUG("SWTPM_NVRAM_LoadData_Linear: request for %s:%d\n",
              name, tpm_number);

    file_nr = SWTPM_NVRAM_Linear_GetFileNr(name);
    if (file_nr == FILE_NR_INVALID) {
        return TPM_FAIL;
    }

    file = &state.hdr->files[file_nr];
    file_offset = le32toh(file->offset);
    file_data_len = le32toh(file->data_length);

    if (!file_offset) {
        return TPM_RETRY;
    }

    if (file_offset < sizeof(struct nvram_linear_hdr) ||
        file_data_len > le32toh(file->section_length) ||
        __builtin_add_overflow(file_offset, file_data_len, &file_end) ||
        file_end > state.length) {
        /* shouldn't happen, but just to be safe */
        return TPM_FAIL;
    }

    if (data == NULL) {
        return TPM_FAIL;
    }

    /*
        TODO: at the moment, callers require a pointer that can be 'free'd, but
        for efficiency, it would be better to return the mapped area directly
    */
    *length = file_data_len;
    *data = malloc(file_data_len);
    if (*data == NULL) {
        return TPM_FAIL;
    }
    memcpy(*data, state.data + file_offset, file_data_len);

    TPM_DEBUG("SWTPM_NVRAM_LoadData_Linear: loaded %dB from %s:%d\n",
              file_data_len, name, tpm_number);

    return 0;
}

static TPM_RESULT
SWTPM_NVRAM_StoreData_Linear(unsigned char *filedata,
                             uint32_t filedata_length,
                             uint32_t tpm_number SWTPM_ATTR_UNUSED,
                             const char *name,
                             const char *uri,
                             TPM_BOOL do_fsync SWTPM_ATTR_UNUSED)
{
    TPM_RESULT rc = 0;
    TPM_BOOL needs_hdr_flush = FALSE;
    TPM_BOOL needs_full_flush = FALSE;
    uint32_t file_nr;
    uint32_t file_offset;
    struct nvram_linear_hdr_file *file;

    TPM_DEBUG("SWTPM_NVRAM_StoreData_Linear: request for %dB to %s:%d\n",
              filedata_length, name, tpm_number);

    file_nr = SWTPM_NVRAM_Linear_GetFileNr(name);
    if (file_nr == FILE_NR_INVALID) {
        return TPM_FAIL;
    }

    file = &state.hdr->files[file_nr];

    if (!file->offset) {
        /* alloc */
        rc = SWTPM_NVRAM_Linear_AllocFile(uri, file_nr, filedata_length);
        if (rc) {
            return rc;
        }
        needs_hdr_flush = TRUE;
    } else if (filedata_length > le32toh(file->section_length)) {
        /* realloc, resize will be done by AllocFile */
        rc = SWTPM_NVRAM_Linear_RemoveFile(uri, file_nr, FALSE);
        if (rc) {
            return rc;
        }
        rc = SWTPM_NVRAM_Linear_AllocFile(uri, file_nr, filedata_length);
        if (rc) {
            return rc;
        }
        needs_full_flush = TRUE;
    }

    /* resize might have changed pointer */
    file = &state.hdr->files[file_nr];
    file_offset = le32toh(file->offset);

    {
        uint32_t file_end;

        if (file_offset < sizeof(struct nvram_linear_hdr) ||
            filedata_length > le32toh(file->section_length) ||
            __builtin_add_overflow(file_offset, filedata_length, &file_end) ||
            file_end > state.length) {
            logprintf(STDERR_FILENO,
                      "SWTPM_NVRAM_StoreData_Linear: file offset=%u length=%u "
                      "would exceed store size %u or section\n",
                      file_offset, filedata_length, state.length);
            return TPM_FAIL;
        }
    }

    if (filedata_length != le32toh(file->data_length)) {
        file->data_length = htole32(filedata_length);
        needs_hdr_flush = TRUE;
    }

    memcpy(state.data + file_offset, filedata, filedata_length);

    TPM_DEBUG("SWTPM_NVRAM_StoreData_Linear: stored %dB to %s:%d\n",
              filedata_length, name, tpm_number);

    if (needs_full_flush) {
        if (state.ops->flush) {
            rc = state.ops->flush(uri, 0, state.length);
        }
        return rc;
    }

    if (needs_hdr_flush) {
        rc = SWTPM_NVRAM_Linear_FlushHeader(uri);
    }

    if (rc == 0 && state.ops->flush) {
        rc = state.ops->flush(uri, file_offset, filedata_length);
    }

    return rc;
}

static TPM_RESULT
SWTPM_NVRAM_DeleteName_Linear(uint32_t tpm_number SWTPM_ATTR_UNUSED,
                              const char *name,
                              TPM_BOOL mustExist SWTPM_ATTR_UNUSED,
                              const char *uri)
{
    TPM_RESULT rc = 0;
    uint32_t file_nr;

    file_nr = SWTPM_NVRAM_Linear_GetFileNr(name);
    if (file_nr == FILE_NR_INVALID) {
        rc = TPM_FAIL;
    }

    if (rc == 0) {
        rc = SWTPM_NVRAM_Linear_RemoveFile(uri, file_nr, TRUE);
    }

    if (rc == 0 && state.ops->flush) {
        /* full flush, RemoveFile can move around data */
        rc = state.ops->flush(uri, 0, state.length);
    }

    return rc;
}

static void SWTPM_NVRAM_Cleanup_Linear(void) {
    if (state.ops && state.ops->cleanup) {
        state.ops->cleanup();
    }
    if (state.loaded_uri) {
        free(state.loaded_uri);
        state.loaded_uri = NULL;
    }
    state.data = NULL;
    state.hdr = NULL;
    state.length = 0;
    state.initialized = FALSE;
}

static TPM_RESULT
SWTPM_NVRAM_CheckState_Linear(const char *uri SWTPM_ATTR_UNUSED,
                              const char *name,
                              size_t *blobsize)
{
    TPM_RESULT rc = 0;
    uint32_t file_nr;
    struct nvram_linear_hdr_file *file;

    file_nr = SWTPM_NVRAM_Linear_GetFileNr(name);
    if (file_nr == FILE_NR_INVALID) {
        rc = TPM_FAIL;
    }

    if (rc == 0) {
         file = &state.hdr->files[file_nr];
         if (file->offset == 0) {
             rc = TPM_RETRY;
         } else {
             *blobsize = le32toh(file->data_length);
         }
    }

    return rc;
}

struct nvram_backend_ops nvram_linear_ops = {
    .prepare = SWTPM_NVRAM_Prepare_Linear,
    .lock    = SWTPM_NVRAM_Lock_Linear,
    .unlock  = SWTPM_NVRAM_Unlock_Linear,
    .load    = SWTPM_NVRAM_LoadData_Linear,
    .store   = SWTPM_NVRAM_StoreData_Linear,
    .delete  = SWTPM_NVRAM_DeleteName_Linear,
    .cleanup = SWTPM_NVRAM_Cleanup_Linear,
    .check_state = SWTPM_NVRAM_CheckState_Linear,
};
