/*
TEA(Tiny Encryption Algorithm) - CTR Implemetation

Generate key:
    tea -g tea.key

Encrypt:
    tea -e input.txt encrypted.txt tea.key

Decrypt:
    tea -d encrypted.txt decrypted.txt tea.key

Compile:
    gcc tea.c -o tea
*/

#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define DELTA 0x9E3779B9 //equal to 2654435769
#define ROUNDS 32

//size of chunks read from file
#define CHUNK_SIZE 4096

//encrypts a single 64-bit block
void tea_encrypt(uint32_t v[2], const uint32_t k[4])
{
    //v0 = first 32 bits of the block; v1 = second 32 bits of the block
    uint32_t v0 = v[0], v1 = v[1], sum = 0;

    for(int i = 0; i < ROUNDS; i++)
    {
        sum += DELTA;
        v0 += ((v1 << 4) + k[0]) ^ (v1 + sum) ^ ((v1 >> 5) + k[1]);
        v1 += ((v0 << 4) + k[2]) ^ (v0 + sum) ^ ((v0 >> 5) + k[3]);
    }

    v[0] = v0; v[1] = v1;
}

//generates a 128-bit TEA key
int generate_key(const char *key_file)
{
    FILE *f = fopen(key_file, "wb");
    if (!f){
        printf("Error: Cannot create key file\n");
        return 0;
    }

    srand((unsigned int)time(NULL));
    uint32_t key[4];
    for (int i = 0; i < 4; i++){
        key[i] = ((uint32_t)rand() << 16) | rand();
    }

    fwrite(key, sizeof(uint32_t), 4, f);
    fclose(f);
    printf("Key generated successfully: %s\n", key_file);
    return 1;
}

int load_key(const char *key_file, uint32_t key[4])
{
    FILE *f = fopen(key_file, "rb");
    if (!f){
        printf("Error: Cannot open key file\n");
        return 0;
    }

    size_t read = fread(key, sizeof(uint32_t), 4, f);
    fclose(f);

    if (read != 4){
        printf("Error: Invalid key size\n");
        return 0;
    }

    return 1;
}

//Mod de functionare: CTR(Counter)
int tea_ctr(const char *input_file, const char *output_file, const char *key_file)
{
    FILE *fin = fopen(input_file, "rb");
    if (!fin){
        printf("Error: Cannot open input file\n");
        return 0;
    }

    FILE *fout = fopen(output_file, "wb");
    if (!fout){
        printf("Error: Cannot open output file\n");
        return 0;
    }

    uint32_t key[4];
    //load encryption key
    if (!load_key(key_file, key)){
        fclose(fin);
        fclose(fout);
        return 0;
    }

    //64-bit counter
    uint64_t counter = 0;
    //buffer used to store file data
    unsigned char buffer[CHUNK_SIZE];
    //buffer used to store encrypted counter
    unsigned char keystream[8];
    //number of bytes read
    size_t bytes_read;

    //eead file chunk by chunk
    while((bytes_read = fread(buffer, 1, CHUNK_SIZE, fin)) > 0)
    {
        //process data in 8-byte blocks
        for (size_t i = 0; i < bytes_read; i += 8)
        {
            uint32_t block[2];
            //split counter into two 32-bit values
            block[0] = (uint32_t)(counter & 0xFFFFFFFF);
            block[1] = (uint32_t)(counter >> 32);
            //encrypt counter to generate keystream
            tea_encrypt(block, key);
            //copy encrypted counter into keystream
            memcpy(keystream, block, 8);

            //handle partial block at end of file
            size_t block_size = 8;
            if (i + 8 > bytes_read){
                block_size = bytes_read - i;
            }

            //XOR plaintext with keystream
            for(size_t j = 0; j < block_size; j++){
                //XOR operation
                buffer[i + j] ^= keystream[j];
            }

            counter++;
        }

        // Write processed chunk into output file
        fwrite(buffer, 1, bytes_read, fout);
    }

    printf("Operation completed successfully\n");

    fclose(fin); fclose(fout);
    return 1;
}

int main(int argc, char *argv[])
{
    if (argc == 3 && strcmp(argv[1], "-g") == 0)
    {
        if (!generate_key(argv[2])){
            return 1;
        }
        return 0;
    }

    if (argc != 5)
    {
        printf("Usage:\n");
        printf("Generate key: ./tea -g key_file\n");
        printf("Encryption: ./tea -e input_file output_file key_file\n");
        printf("Decryption: ./tea -d input_file output_file key_file\n");
        return 1;
    }

    const char *mode = argv[1];
    const char *input_file = argv[2];
    const char *output_file = argv[3];
    const char *key_file = argv[4];

    if (strcmp(mode, "-e") == 0){
        if (!tea_ctr(input_file, output_file, key_file)){
            return 1;
        }
    }
    else if (strcmp(mode, "-d") == 0){
        if (!tea_ctr(input_file, output_file, key_file)){
            return 1;
        }
    }
    else{
        printf("Error: Invalid mode\n");
        return 1;
    }

    return 0;
}