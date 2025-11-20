#pragma once

#ifndef PEER_H
#define PEER_H

#include "common.h"
#include "sha256.h"

// Protokol Kommandoer
#define COMMAND_REGISTER         1
#define COMMAND_RETRIEVE         2
#define COMMAND_INFORM           3

// Protokol Status Koder
#define STATUS_OK                1
#define STATUS_PEER_EXISTS       2
#define STATUS_PEER_MISSING      3
#define STATUS_BAD_PASSWORD      4
#define STATUS_BAD_REQUEST       5
#define STATUS_OTHER             6
#define STATUS_MALFORMED         7

// container for file paths
typedef struct FilePath {
    char path[PATH_LEN];
} FilePath_t;

// container for assembling request message headers
typedef struct RequestHeader {
    char ip[IP_LEN];
    uint32_t port;
    hashdata_t signature;
    uint32_t command;
    uint32_t length;
} RequestHeader_t;

// container for assembling reply message headers
typedef struct ReplyHeader {
    uint32_t length;
    uint32_t status;
    uint32_t this_block;
    uint32_t block_count;
    hashdata_t block_hash;
    hashdata_t total_hash;
} ReplyHeader_t;

// container for sending ip and port over a network
typedef struct NetworkAddress {
    char ip[IP_LEN];
    uint32_t port;
    char salt[SALT_LEN];
    hashdata_t signature;
} NetworkAddress_t;

// Funktioner til protokol-håndtering
int send_register_request(int sockfd, NetworkAddress_t* address);
int send_retrieve_request(int sockfd, const char* filename);
int handle_register_response(int sockfd);
int handle_retrieve_response(int sockfd, const char* filename);

#endif // PEER_H
