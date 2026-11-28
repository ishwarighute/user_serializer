#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_MAX_LEN 64
#define EMAIL_MAX_LEN 128

typedef struct {
    uint32_t id;
    char name[NAME_MAX_LEN];
    char email[EMAIL_MAX_LEN];
    uint64_t checksum;
} User;

/*
 * Computes a deterministic 64-bit checksum over the payload fields
 * (id, name, email) byte-by-byte so uninitialized struct padding bytes
 * never affect checksum verification.
 */
static uint64_t compute_checksum(const User *user) {
    uint64_t hash = 14695981039346656037ULL; /* FNV-1a 64-bit offset basis */
    const uint64_t prime = 1099511628211ULL;

    const uint8_t *id_bytes = (const uint8_t *)&user->id;
    for (size_t i = 0; i < sizeof(user->id); i++) {
        hash ^= id_bytes[i];
        hash *= prime;
    }

    for (size_t i = 0; i < sizeof(user->name); i++) {
        hash ^= (uint8_t)user->name[i];
        hash *= prime;
    }

    for (size_t i = 0; i < sizeof(user->email); i++) {
        hash ^= (uint8_t)user->email[i];
        hash *= prime;
    }

    return hash;
}

/*
 * Initializes a User struct safely, truncating strings if needed and
 * ensuring null termination.
 */
bool init_user(User *user, uint32_t id, const char *name, const char *email) {
    if (!user || !name || !email) {
        return false;
    }

    memset(user, 0, sizeof(*user));
    user->id = id;

    strncpy(user->name, name, NAME_MAX_LEN - 1);
    user->name[NAME_MAX_LEN - 1] = '\0';

    strncpy(user->email, email, EMAIL_MAX_LEN - 1);
    user->email[EMAIL_MAX_LEN - 1] = '\0';

    user->checksum = compute_checksum(user);
    return true;
}

/*
 * Serializes a single User record to an open binary file stream.
 */
bool write_user_to_stream(FILE *fp, const User *user) {
    if (!fp || !user) {
        return false;
    }

    User record = *user;
    record.checksum = compute_checksum(&record);

    size_t written = fwrite(&record, sizeof(User), 1, fp);
    if (written != 1) {
        perror("fwrite failed while writing User record");
        return false;
    }
    return true;
}

/*
 * Appends (or overwrites if overwrite=true) an array of User records
 * to a binary file.
 */
bool save_users_to_file(const char *filename, const User *users, size_t count, bool overwrite) {
    if (!filename || (!users && count > 0)) {
        fprintf(stderr, "Invalid arguments to save_users_to_file\n");
        return false;
    }

    const char *mode = overwrite ? "wb" : "ab";
    FILE *fp = fopen(filename, mode);
    if (!fp) {
        fprintf(stderr, "Error opening '%s' (%s): %s\n", filename, mode, strerror(errno));
        return false;
    }

    bool all_ok = true;
    for (size_t i = 0; i < count; i++) {
        if (!write_user_to_stream(fp, &users[i])) {
            all_ok = false;
            break;
        }
    }

    if (fflush(fp) != 0) {
        perror("fflush failed");
        all_ok = false;
    }

    if (fclose(fp) != 0) {
        perror("fclose failed");
        all_ok = false;
    }

    return all_ok;
}

/*
 * Reads all User records from a binary file, validates each record's
 * checksum, and prints valid records while reporting corrupt or truncated data.
 * Returns the number of valid records deserialized.
 */
size_t read_and_validate_users(const char *filename) {
    if (!filename) {
        fprintf(stderr, "Invalid filename\n");
        return 0;
    }

    FILE *fp = fopen(filename, "rb");
    if (!fp) {
        fprintf(stderr, "Error opening '%s' for reading: %s\n", filename, strerror(errno));
        return 0;
    }

    size_t record_index = 0;
    size_t valid_count = 0;
    User record;

    while (true) {
        memset(&record, 0, sizeof(record));
        size_t items_read = fread(&record, sizeof(User), 1, fp);

        if (items_read == 1) {
            record_index++;
            uint64_t expected_checksum = compute_checksum(&record);

            if (record.checksum == expected_checksum) {
                printf("  [OK] Record #%zu -> ID: %u | Name: %s | Email: %s | Checksum: 0x%016llx\n",
                       record_index,
                       record.id,
                       record.name,
                       record.email,
                       (unsigned long long)record.checksum);
                valid_count++;
            } else {
                fprintf(stderr,
                        "  [CORRUPT] Record #%zu checksum mismatch! Stored: 0x%016llx, Expected: 0x%016llx\n",
                        record_index,
                        (unsigned long long)record.checksum,
                        (unsigned long long)expected_checksum);
            }
        } else {
            /* Check whether we hit clean EOF, a stream error, or a partial record */
            if (ferror(fp)) {
                fprintf(stderr, "  [ERROR] I/O error while reading record #%zu: %s\n",
                        record_index + 1, strerror(errno));
            } else if (feof(fp)) {
                /* Verify if extra trailing bytes existed that didn't form a full User struct */
                clearerr(fp);
                long current_pos = ftell(fp);
                if (current_pos >= 0 && fseek(fp, 0, SEEK_END) == 0) {
                    long end_pos = ftell(fp);
                    if (end_pos > current_pos) {
                        fprintf(stderr,
                                "  [TRUNCATED] Trailing incomplete record detected (%ld trailing bytes at end of file).\n",
                                end_pos - current_pos);
                    }
                }
            }
            break;
        }
    }

    if (fclose(fp) != 0) {
        perror("fclose failed after reading");
    }

    return valid_count;
}

/*
 * Helper for testing: flips a single bit inside the second record's
 * payload in a copy of the binary file to simulate disk/transfer corruption.
 */
static bool create_corrupted_copy(const char *src_file, const char *dst_file) {
    FILE *in = fopen(src_file, "rb");
    if (!in) {
        perror("Failed to open source file for corruption test");
        return false;
    }

    if (fseek(in, 0, SEEK_END) != 0) {
        fclose(in);
        return false;
    }
    long size = ftell(in);
    rewind(in);

    if (size <= 0) {
        fclose(in);
        return false;
    }

    uint8_t *buffer = malloc((size_t)size);
    if (!buffer) {
        fclose(in);
        return false;
    }

    if (fread(buffer, 1, (size_t)size, in) != (size_t)size) {
        free(buffer);
        fclose(in);
        return false;
    }
    fclose(in);

    /* Corrupt a byte inside the second record's name field */
    size_t target_offset = sizeof(User) + offsetof(User, name) + 2;
    if (target_offset < (size_t)size) {
        buffer[target_offset] ^= 0x01;
    }

    FILE *out = fopen(dst_file, "wb");
    if (!out) {
        free(buffer);
        return false;
    }

    bool ok = (fwrite(buffer, 1, (size_t)size, out) == (size_t)size);
    free(buffer);
    if (fclose(out) != 0) {
        ok = false;
    }
    return ok;
}

int main(void) {
    const char *db_file = "users.bin";
    const char *corrupt_file = "users_corrupt.bin";

    User users[3];
    if (!init_user(&users[0], 101, "Aarav Sharma", "aarav.sharma@example.com") ||
        !init_user(&users[1], 102, "Meera Nair", "meera.nair@example.com") ||
        !init_user(&users[2], 103, "Rohan Kulkarni", "rohan.k@example.com")) {
        fprintf(stderr, "Failed to initialize user records\n");
        return EXIT_FAILURE;
    }

    printf("=== 1. Writing multiple user records to '%s' ===\n", db_file);
    if (!save_users_to_file(db_file, users, 3, true)) {
        fprintf(stderr, "Failed to save user records\n");
        return EXIT_FAILURE;
    }

    printf("\n=== 2. Reading and validating records from '%s' ===\n", db_file);
    size_t valid = read_and_validate_users(db_file);
    printf("Summary: %zu of 3 records valid.\n", valid);

    printf("\n=== 3. Testing corrupt file handling ('%s') ===\n", corrupt_file);
    if (create_corrupted_copy(db_file, corrupt_file)) {
        size_t corrupt_valid = read_and_validate_users(corrupt_file);
        printf("Summary on corrupted file: %zu of 3 records valid.\n", corrupt_valid);
    }

    printf("\n=== 4. Testing missing file handling ===\n");
    read_and_validate_users("non_existent_users.bin");

    return EXIT_SUCCESS;
}