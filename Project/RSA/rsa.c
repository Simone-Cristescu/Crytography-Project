/*
RSA - Implementation using GMP for big numbers

Generate keys:
    ./rsa.exe -g public.key private.key

Encrypt:
    ./rsa.exe -e input.txt encrypted.txt public.key

Decrypt:
    ./rsa.exe -d encrypted.txt decrypted.txt private.key

Compile:
    gcc rsa.c -o rsa.exe -lgmp

Requirements:
    sudo apt update
    sudo apt install libgmp-dev
*/

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <gmp.h>

#define KEY_BITS 1024
#define PRIME_BITS 512
#define PLAINTEXT_BLOCK_SIZE 117
#define ENCRYPTED_BLOCK_SIZE 128

void generate_prime(mpz_t prime, gmp_randstate_t random_state) {
    do {
        mpz_urandomb(prime, random_state, PRIME_BITS);
        mpz_setbit(prime, PRIME_BITS - 1);
        mpz_nextprime(prime, prime);
    } while (mpz_sizeinbase(prime, 2) > PRIME_BITS);
}

int generate_keys(const char *public_key_file, const char *private_key_file) {
    // RSA uses:
    // p and q = two large prime numbers
    // n = modulus
    // phi = Euler totient
    // e = public exponent
    // d = private exponent
    mpz_t p, q, n, phi, e, d, p_minus_1, q_minus_1;
    gmp_randstate_t random_state;

    mpz_inits(p, q, n, phi, e, d, p_minus_1, q_minus_1, NULL);
    gmp_randinit_default(random_state);
    //use current time as random seed
    gmp_randseed_ui(random_state, (unsigned long)time(NULL));

    //generate p and q(the prime numbers we will be using)
    generate_prime(p, random_state);
    do {
        generate_prime(q, random_state);
    } while (mpz_cmp(p, q) == 0);

    // compute RSA modulus:
    mpz_mul(n, p, q); // n = p * q
    mpz_sub_ui(p_minus_1, p, 1); // compute (p - 1)
    mpz_sub_ui(q_minus_1, q, 1); // compute (q - 1)

    // compute Euler totient:
    // phi(n) = (p - 1) * (q - 1)
    mpz_mul(phi, p_minus_1, q_minus_1);

    // choose public exponent:
    // e = 65537
    mpz_set_ui(e, 65537);

    // compute private exponent:
    // d = e^-1 mod phi(n)
    
    // mpz_invert computes modular inverse
    
    // returns 0 if inverse does not exist
    if (mpz_invert(d, e, phi) == 0) {
        printf("Error: Could not generate private exponent\n");
        return 0;
    }

    FILE *public_file = fopen(public_key_file, "w");
    FILE *private_file = fopen(private_key_file, "w");
    if (!public_file || !private_file) {
        printf("Error: Cannot create key files\n");
        return 0;
    }

    gmp_fprintf(public_file, "%Zx\n%Zx\n", n, e);
    gmp_fprintf(private_file, "%Zx\n%Zx\n", n, d);

    fclose(public_file);
    fclose(private_file);

    mpz_clears(p, q, n, phi, e, d, p_minus_1, q_minus_1, NULL);
    gmp_randclear(random_state);

    printf("Keys generated successfully\n");
    return 1;
}

int load_key(const char *key_file, mpz_t n, mpz_t exponent) {
    FILE *file = fopen(key_file, "r");
    if (!file) {
        printf("Error: Cannot open key file\n");
        return 0;
    }

    if (mpz_inp_str(n, file, 16) == 0 || mpz_inp_str(exponent, file, 16) == 0) {
        printf("Error: Invalid key file\n");
        fclose(file);
        return 0;
    }

    fclose(file);
    return 1;
}

//convert a GMP big number into a fixed-size byte array
void number_to_fixed_bytes(mpz_t number, unsigned char *buffer, size_t size) {
    memset(buffer, 0, size);

    size_t bytes_written = 0;
    unsigned char temp[ENCRYPTED_BLOCK_SIZE];

    memset(temp, 0, sizeof(temp));

    // convert GMP number into byte array
    //
    // temp           - destination buffer
    // &bytes_written - number of bytes written
    // 1              - most significant word first
    // 1              - 1 byte per word
    // 1              - most significant byte first
    // 0              - no nails
    // number         - GMP number to export
    mpz_export(temp, &bytes_written, 1, 1, 1, 0, number);

    if (bytes_written > size) {
        printf("Error: Number does not fit in output block\n");
        return;
    }

    memcpy(buffer + size - bytes_written, temp, bytes_written);
}

//convert byte array into GMP big number
void bytes_to_number(mpz_t number, unsigned char *buffer, size_t size) {
    mpz_import(number, size, 1, 1, 1, 0, buffer);
}

int rsa_encrypt_file(const char *input_file, const char *output_file, const char *key_file) {
    FILE *fin = fopen(input_file, "rb");
    FILE *fout = fopen(output_file, "wb");
    if (!fin || !fout) {
        printf("Error: Cannot open files\n");
        return 0;
    }

    //n = modulus
    //e = public exponent
    //message = plaintext block
    //encrypted = ciphertext block
    mpz_t n, e, message, encrypted;
    mpz_inits(n, e, message, encrypted, NULL);

    if (!load_key(key_file, n, e)) {
        return 0;
    }

    unsigned char plain_block[PLAINTEXT_BLOCK_SIZE]; //plaintext buffer
    unsigned char encrypted_block[ENCRYPTED_BLOCK_SIZE];  //ncrypted buffer

    size_t bytes_read;

    //read plaintext file block by block
    while ((bytes_read = fread(plain_block, 1, PLAINTEXT_BLOCK_SIZE, fin)) > 0) {
        //convert plaintext bytes into GMP number
        bytes_to_number(message, plain_block, bytes_read);

        if (mpz_cmp(message, n) >= 0) {
            printf("Error: Message block is too large\n");
            return 0;
        }

        //ciphertext = plaintext^e mod n
        mpz_powm(encrypted, message, e, n);
        number_to_fixed_bytes(encrypted, encrypted_block, ENCRYPTED_BLOCK_SIZE);

        uint32_t original_size = (uint32_t)bytes_read;//save original plaintext block size in case last block is smaller 

        fwrite(&original_size, sizeof(uint32_t), 1, fout);
        fwrite(encrypted_block, 1, ENCRYPTED_BLOCK_SIZE, fout);
    }

    fclose(fin); fclose(fout);
    mpz_clears(n, e, message, encrypted, NULL);//free memory
    printf("Encryption completed successfully\n");
    return 1;
}

int rsa_decrypt_file(const char *input_file, const char *output_file, const char *key_file) {
    FILE *fin = fopen(input_file, "rb");
    FILE *fout = fopen(output_file, "wb");
    if (!fin|| !fout) {
        printf("Error: Cannot open files\n");
        return 0;
    }

    //n = modulus
    //d = private exponent
    //encrypted = ciphertext block
    //decrypted = plaintext block
    mpz_t n, d, encrypted, decrypted;
    mpz_inits(n, d, encrypted, decrypted, NULL);

    if (!load_key(key_file, n, d)) {
        return 0;
    }

    unsigned char encrypted_block[ENCRYPTED_BLOCK_SIZE];
    unsigned char plain_block[PLAINTEXT_BLOCK_SIZE];

    uint32_t original_size;

    while (fread(&original_size, sizeof(uint32_t), 1, fin) == 1) {
        if (original_size > PLAINTEXT_BLOCK_SIZE) {
            printf("Error: Invalid block size\n");
            return 0;
        }       

        if (fread(encrypted_block, 1, ENCRYPTED_BLOCK_SIZE, fin) != ENCRYPTED_BLOCK_SIZE) {
            printf("Error: Invalid encrypted file\n");
            return 0;
        }

        //convert encrypted bytes into GMP number
        bytes_to_number(encrypted, encrypted_block, ENCRYPTED_BLOCK_SIZE);
        //plaintext = ciphertext^d mod n
        mpz_powm(decrypted, encrypted, d, n);

        //convert decrypted GMP number into bytes
        number_to_fixed_bytes(decrypted, plain_block, original_size);
        fwrite(plain_block, 1, original_size, fout);
    }

    fclose(fin); fclose(fout);
    mpz_clears(n, d, encrypted, decrypted, NULL);
    printf("Decryption completed successfully\n");
    return 1;
}

int main(int argc, char *argv[]) {
    if (argc == 4 && strcmp(argv[1], "-g") == 0) {
        return generate_keys(argv[2], argv[3]) ? 0 : 1;
    }

    if (argc != 5) {
        printf("Usage:\n");
        printf("Generate keys: ./rsa.exe -g public.key private.key\n");
        printf("Encryption:    ./rsa.exe -e input.txt encrypted.txt public.key\n");
        printf("Decryption:    ./rsa.exe -d encrypted.txt decrypted.txt private.key\n");
        return 1;
    }

    if (strcmp(argv[1], "-e") == 0) {
        return rsa_encrypt_file(argv[2], argv[3], argv[4]) ? 0 : 1;
    }

    if (strcmp(argv[1], "-d") == 0) {
        return rsa_decrypt_file(argv[2], argv[3], argv[4]) ? 0 : 1;
    }

    printf("Error: Invalid mode\n");
    return 1;
}