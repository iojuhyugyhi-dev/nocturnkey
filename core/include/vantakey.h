// The C interface to Vantakey's encryption engine. See core/src/ffi.rs.
#ifndef VANTAKEY_H
#define VANTAKEY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    const uint8_t *_Nullable ptr;
    size_t len;
} VkSlice;

typedef struct {
    uint8_t *_Nullable ptr;
    size_t len;
} VkBuf;

typedef struct {
    VkBuf name;
    VkBuf fingerprint;
    uint32_t created;
    uint8_t version;
    bool quantum_encryption;
    bool quantum_signing;
    bool can_encrypt;
    bool expired;
    bool revoked;
    bool holds_secret;
} VkKeyInfo;

// What was inside a message, and who signed it. Free the data.
typedef struct {
    VkBuf data;
    int32_t signer;
    uint32_t signed_at;
    bool for_others;
} VkOpened;

// 0 means success. dsa_verify: 0 good, 1 bad signature, anything else an error.
typedef struct {
    int32_t (*_Nonnull kem_public)(const uint8_t *_Nonnull seed, uint8_t *_Nonnull public_key);
    int32_t (*_Nonnull kem_encapsulate)(const uint8_t *_Nonnull public_key, uint8_t *_Nonnull ciphertext, uint8_t *_Nonnull shared);
    int32_t (*_Nonnull kem_decapsulate)(const uint8_t *_Nonnull seed, const uint8_t *_Nonnull ciphertext, uint8_t *_Nonnull shared);
    int32_t (*_Nonnull dsa_public)(const uint8_t *_Nonnull seed, uint8_t *_Nonnull public_key);
    int32_t (*_Nonnull dsa_sign)(const uint8_t *_Nonnull seed, const uint8_t *_Nonnull message, size_t message_len, uint8_t *_Nonnull signature);
    int32_t (*_Nonnull dsa_verify)(const uint8_t *_Nonnull public_key, const uint8_t *_Nonnull message, size_t message_len, const uint8_t *_Nonnull signature);
} VkQuantumProvider;

#define VK_UNSIGNED (-1)
#define VK_UNKNOWN_SIGNER (-2)

void vk_free(VkBuf buf);
void vk_set_quantum_provider(const VkQuantumProvider *_Nullable provider);

int32_t vk_make_key(VkSlice name, VkSlice password, int32_t kind, uint8_t argon_exp, VkBuf *_Nonnull secret_out, VkBuf *_Nonnull public_out);
int32_t vk_check_password(VkSlice secret, VkSlice password);
int32_t vk_relock(VkSlice secret, VkSlice old_password, VkSlice new_password, uint8_t argon_exp, VkBuf *_Nonnull out);
int32_t vk_retire(VkSlice secret, VkSlice password, bool planned, VkBuf *_Nonnull out);
int32_t vk_export_secret(VkSlice secret, VkSlice password, bool older_software, VkBuf *_Nonnull out);
int32_t vk_public_part(VkSlice secret, VkBuf *_Nonnull out);
VkBuf vk_random_words(size_t count);
double vk_rate_password(VkSlice password, VkSlice about);
double vk_weakest_allowed(void);
int32_t vk_inspect(VkSlice key, VkKeyInfo *_Nonnull out);
int32_t vk_armor_public(VkSlice key, VkBuf *_Nonnull out);
int32_t vk_encrypt(VkSlice data, const VkSlice *_Nullable recipients, size_t recipient_count, VkSlice signer_key, VkSlice signer_password, bool hide_recipients, bool armor, VkBuf *_Nonnull out);
int32_t vk_decrypt(VkSlice message, VkSlice secret, VkSlice password, const VkSlice *_Nullable known, size_t known_count, VkOpened *_Nonnull out);
// 0 unknown, 1 public key, 2 private key, 3 locked message, 4 message anyone can read, 5 separate signature.
int32_t vk_identify(VkSlice data);
int32_t vk_open_signed(VkSlice message, const VkSlice *_Nullable known, size_t known_count, VkOpened *_Nonnull out);
int32_t vk_sign_text(VkSlice text, VkSlice secret, VkSlice password, VkBuf *_Nonnull out);
int32_t vk_sign(VkSlice data, VkSlice secret, VkSlice password, VkBuf *_Nonnull out);
int32_t vk_verify(VkSlice data, VkSlice signature, const VkSlice *_Nullable known, size_t known_count, VkOpened *_Nonnull out);

int32_t vk_contact_key(VkSlice key, VkBuf *_Nonnull out);
int32_t vk_merge_keys(VkSlice old_key, VkSlice new_key, VkBuf *_Nonnull out);
int32_t vk_safety_words(VkSlice key, VkBuf *_Nonnull out);

// The moving code. A collector may only be used by one thread at a time.
typedef struct VkSender VkSender;
typedef struct VkCollector VkCollector;
int32_t vk_sender_new(VkSlice data, bool coarse, VkSender *_Nullable *_Nonnull out, uint32_t *_Nonnull parts_out);
int32_t vk_sender_frame(const VkSender *_Nonnull sender, uint32_t index, VkBuf *_Nonnull squares_out, uint32_t *_Nonnull width_out);
void vk_sender_free(VkSender *_Nullable sender);
VkCollector *_Nonnull vk_collector_new(void);
// 1: complete. 0: more needed, see have and need. -1: some other QR code.
int32_t vk_collector_add(VkCollector *_Nonnull collector, VkSlice text, uint32_t *_Nonnull have, uint32_t *_Nonnull need);
int32_t vk_collector_take(VkCollector *_Nonnull collector, VkBuf *_Nonnull out);
void vk_collector_free(VkCollector *_Nullable collector);

size_t vk_selftest_count(void);
VkBuf vk_selftest_title(size_t index);
bool vk_selftest_run(size_t index, const VkQuantumProvider *_Nullable provider, VkBuf *_Nonnull note);

#endif
