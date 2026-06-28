/*
ChaCha20 Implemetation

Generate key:
    ./chacha20 -g chacha.key

Encrypt:
    ./chacha20 -e input.txt encrypted.txt chacha.key

Decrypt:
    ./chacha20 -d encrypted.txt decrypted.txt chacha.key

Compile:
    gcc chacha20.c -o chacha20
*/

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CHUNK 4096
//rotate a 32-bit integer left by n bits
#define ROTL(x,n) (((x) << (n)) | ((x) >> (32 - (n))))

void quarter_round(uint32_t *a, uint32_t *b, uint32_t *c, uint32_t *d) {
    *a += *b; *d ^= *a; *d = ROTL(*d,16);
    *c += *d; *b ^= *c; *b = ROTL(*b,12);
    *a += *b; *d ^= *a; *d = ROTL(*d,8);
    *c += *d; *b ^= *c; *b = ROTL(*b,7);
}

void chacha_block(uint8_t out[64], uint32_t key[8], uint32_t ctr, uint32_t nonce[3]) {
    uint32_t x[16] = {
        0x61707865, 0x3320646e, 0x79622d32, 0x6b206574,
        key[0], key[1], key[2], key[3],
        key[4], key[5], key[6], key[7],
        ctr, nonce[0], nonce[1], nonce[2]
    };

    uint32_t orig[16];
    memcpy(orig, x, 64);

    for (int i = 0; i < 10; i++) {
        quarter_round(&x[0], &x[4], &x[8],  &x[12]);
        quarter_round(&x[1], &x[5], &x[9],  &x[13]);
        quarter_round(&x[2], &x[6], &x[10], &x[14]);
        quarter_round(&x[3], &x[7], &x[11], &x[15]);

        quarter_round(&x[0], &x[5], &x[10], &x[15]);
        quarter_round(&x[1], &x[6], &x[11], &x[12]);
        quarter_round(&x[2], &x[7], &x[8],  &x[13]);
        quarter_round(&x[3], &x[4], &x[9],  &x[14]);
    }

    for (int i = 0; i < 16; i++)
        x[i] += orig[i];

    memcpy(out, x, 64);
}

void apply_chacha(uint8_t *buf, size_t len, uint32_t key[8], uint32_t nonce[3], uint32_t *ctr) {
    uint8_t stream[64];

    for (size_t off = 0; off < len; off += 64){
        chacha_block(stream, key, (*ctr)++, nonce);

        size_t n = len - off < 64 ? len - off : 64;

        for (size_t i = 0; i < n; i++) buf[off + i] ^= stream[i];
    }
}

int gen_key(const char *key_file) {
    FILE *f = fopen(key_file, "wb");
    if (!f) {
        printf("Error: Cannot create key file\n");
        return 0;
    }

    srand((unsigned int)time(NULL));
    uint32_t key[8];
    for(int i = 0; i < 8; i++)
        key[i] = ((uint32_t)rand() << 16) | rand();

    fwrite(key, sizeof(uint32_t), 8, f);
    fclose(f);
    printf("Key generated successfully: %s\n", key_file);
    return 1;
}

int load_key(const char *key_file, uint32_t key[8])
{
    FILE *f = fopen(key_file, "rb");
    if (!f){
        printf("Error: Cannot open key file\n");
        return 0;
    }

    size_t read = fread(key, sizeof(uint32_t), 8, f);
    fclose(f);

    if (read != 8){
        printf("Error: Invalid key size\n");
        return 0;
    }

    return 1;
}

int process_file(const char *input_file, const char *output_file, const char *key_file, int enc) {
    FILE *fin = fopen(input_file, "rb");
    FILE *fout = fopen(output_file, "wb");
    if (!fin || !fout) {
        printf("Cannot open input or output file\n");
        exit(1);
    }

    uint32_t key[8], nonce[3], ctr = 0;
    uint8_t buf[CHUNK];
    size_t n;
    load_key(key_file, key);

    //enc = 1 - encrypt
    //enc = 0 - decrypt
    if(enc){
        srand((unsigned int)time(NULL));
        //generate random nonce
        for (int i = 0; i < 3; i++)
            //create random 32-bit value
            nonce[i] = ((uint32_t)rand() << 16) | rand();

        fwrite(nonce, sizeof(uint32_t), 3, fout);//write nonce at the beggining of encrypted file
    } 
    else{
        //to decrypt we read the nonce from the encryoted file
        if (fread(nonce, sizeof(uint32_t), 3, fin) != 3) {
            printf("Missing nonce\n");
            return 1;
        }
    }

    //read file chunk by chunk
    while ((n = fread(buf, 1, CHUNK, fin)) > 0) {
        apply_chacha(buf, n, key, nonce, &ctr);
        fwrite(buf, 1, n, fout);
    }

    fclose(fin);
    fclose(fout);
}

int main(int argc, char *argv[])
{
    if (argc == 3 && strcmp(argv[1], "-g") == 0){
        gen_key(argv[2]);
        return 0;
    }

    if (argc != 5){
        printf("Usage:\n");
        printf("Generate key: ./chacha20 -g keyfile\n");
        printf("Encrypt: ./chacha20 -e input_file output_file key_file\n");
        printf("Decrypt: ./chacha20 -d input_file output_file key_file\n");
        return 1;
    }

    const char *mode = argv[1];
    const char *input_file = argv[2];
    const char *output_file = argv[3];
    const char *key_file = argv[4];

    if (strcmp(mode, "-e") == 0){
        process_file(input_file, output_file, key_file, 1);
        return 0;
    }
    else if (strcmp(mode, "-d") == 0)
    {
        process_file(input_file, output_file, key_file, 0);
        return 0;
    }
    else
    {
        printf("Error: Invalid mode.\n");
        return 1;
    }

    return 0;
}