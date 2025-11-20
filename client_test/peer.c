#include <stdlib.h>
#include <stdio.h>
#include <math.h>
#include <netdb.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <string.h>
#include <time.h>
#include <errno.h>
#include <stdarg.h>
#include <time.h>

#ifdef __APPLE__
#include "./endian.h"
#else
#include <endian.h>
#endif

#include "./peer.h"

#define MAX_RETRY_ATTEMPTS 3
#define RETRY_DELAY_SECONDS 2

// Global variables to be used by both the server and client side of the peer.
// Note the addition of mutexs to prevent race conditions.
NetworkAddress_t *my_address;
NetworkAddress_t** network = NULL;
uint32_t peer_count = 0;
pthread_mutex_t network_mutex = PTHREAD_MUTEX_INITIALIZER;

// Generel forbindelses-wrapper funktion
int robust_connect(int sock, const struct sockaddr *addr, socklen_t addrlen) {
    int attempts = 0;
    int result;

    while (attempts < MAX_RETRY_ATTEMPTS) {
        result = connect(sock, addr, addrlen);
        if (result == 0) return 0;  // Succesfuld forbindelse
        
        perror("Connection attempt failed");
        attempts++;
        
        if (attempts < MAX_RETRY_ATTEMPTS) {
            fprintf(stderr, "Retrying connection... (Attempt %d/%d)\n", 
                    attempts, MAX_RETRY_ATTEMPTS);
            sleep(RETRY_DELAY_SECONDS);
        }
    }
    
    return -1;  // Alle forsøg fejlede
}

// Sender ét blok-svar i præcis det format som Python's assemble_reply() laver:
// [4 bytes length][4 status][4 block_num][4 block_count]
// [32 block_hash][32 total_hash][body]
int send_reply_block(
    int client_sock,
    uint32_t status,
    uint32_t block_num,
    uint32_t block_count,
    const unsigned char *body,
    uint32_t body_len,
    const unsigned char *total_hash   // 32 bytes
) {
    hashdata_t block_hash;
    unsigned char buffer[MAX_MSG_LEN];
    uint32_t offset = 0;

    // Sørg for at body + header kan være i én besked
    // Header er 80 bytes: 4+4+4+4+32+32
    if (body_len > MAX_MSG_LEN - 80) {
        fprintf(stderr, "Body too large for one message\n");
        return -1;
    }

    // block_hash = SHA256(body)
    get_data_sha((const char *)body, block_hash, body_len, SHA256_HASH_SIZE);

    // length
    uint32_t n_len = htonl(body_len);
    memcpy(buffer + offset, &n_len, 4); offset += 4;

    // status
    uint32_t n_status = htonl(status);
    memcpy(buffer + offset, &n_status, 4); offset += 4;

    // block number
    uint32_t n_block = htonl(block_num);
    memcpy(buffer + offset, &n_block, 4); offset += 4;

    // block count
    uint32_t n_blocks = htonl(block_count);
    memcpy(buffer + offset, &n_blocks, 4); offset += 4;

    // block_hash (32)
    memcpy(buffer + offset, block_hash, SHA256_HASH_SIZE);
    offset += SHA256_HASH_SIZE;

    // total_hash (32)
    memcpy(buffer + offset, total_hash, SHA256_HASH_SIZE);
    offset += SHA256_HASH_SIZE;

    // body
    memcpy(buffer + offset, body, body_len);
    offset += body_len;

    // send hele pakken på én gang
    ssize_t sent = send(client_sock, buffer, offset, 0);
    if (sent != (ssize_t)offset) {
        perror("send_reply_block send failed");
        return -1;
    }

    return 0;
}


void log_message(int level, const char* format, ...) {
    va_list args;
    FILE* log_file;
    time_t now;
    char timestamp[20];
    
    // Åbn log fil
    log_file = fopen("peer_log.txt", "a");
    if (log_file == NULL) return;

    // Hent nuværende tidspunkt
    time(&now);
    strftime(timestamp, sizeof(timestamp), "%Y-%m-%d %H:%M:%S", localtime(&now));

    // Vælg log niveau
    const char* level_str;
    switch(level) {
        case LOG_ERROR:   level_str = "ERROR  "; break;
        case LOG_WARNING: level_str = "WARNING"; break;
        case LOG_INFO:    level_str = "INFO   "; break;
        case LOG_DEBUG:   level_str = "DEBUG  "; break;
        default:          level_str = "UNKNOWN"; break;
    }

    // Skriv log niveau og timestamp
    fprintf(log_file, "[%s] %s: ", timestamp, level_str);

    // Skriv selve beskeden
    va_start(args, format);
    vfprintf(log_file, format, args);
    va_end(args);
    
    fprintf(log_file, "\n");
    fclose(log_file);
}

// Funktion til at validere og rydde op i netværkslisten
void validate_network_peers(void) {
    pthread_mutex_lock(&network_mutex);
    
    for (uint32_t i = 0; i < peer_count; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in peer_addr;
        
        peer_addr.sin_family = AF_INET;
        peer_addr.sin_port = htons(network[i]->port);
        inet_pton(AF_INET, network[i]->ip, &peer_addr.sin_addr);

        // Test forbindelsen til peer
        if (connect(sock, (struct sockaddr *)&peer_addr, sizeof(peer_addr)) < 0) {
            // Peer er utilgængelig - fjern fra listen
            free(network[i]);
            
            // Flyt de resterende peers
            for (uint32_t j = i; j < peer_count - 1; j++) {
                network[j] = network[j+1];
            }
            
            peer_count--;
            i--;  // Juster tæller efter fjernelse
        }
        
        close(sock);
    }
    
    pthread_mutex_unlock(&network_mutex);
}

// Netværks-vedligeholdelses tråd
void* network_maintenance_thread(void* arg __attribute__((unused))) {
    while (1) {
        sleep(300);  // Hver 5. minut
        validate_network_peers();
    }
    return NULL;
}

// Funktion til at sende "Inform" besked til alle peers om en ny peer
void inform_network_about_new_peer(NetworkAddress_t* new_peer) {
    pthread_mutex_lock(&network_mutex);
    
    for (uint32_t i = 0; i < peer_count; i++) {
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in server_addr;
        
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(network[i]->port);
        inet_pton(AF_INET, network[i]->ip, &server_addr.sin_addr);

        if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
            perror("Inform connection failed");
            close(sock);
            continue;
        }

        RequestHeader_t request_header;
        memset(&request_header, 0, sizeof(request_header));
        request_header.command = htonl(COMMAND_INFORM);
        request_header.port = htonl(new_peer->port);
        memcpy(request_header.ip, new_peer->ip, IP_LEN);
        memcpy(request_header.signature, new_peer->signature, sizeof(hashdata_t));
        request_header.length = htonl(0);

        if (send(sock, &request_header, sizeof(request_header), 0) < 0) {
            perror("Inform send failed");
        }

        close(sock);
    }

    pthread_mutex_unlock(&network_mutex);
}


// Funktion til at tilføje en peer til netværkslisten
void add_peer_to_network(NetworkAddress_t* new_peer) {
    int should_inform = 0;

    pthread_mutex_lock(&network_mutex);
    
    // Tjek om peer allerede eksisterer
    for (uint32_t i = 0; i < peer_count; i++) {
        if (strcmp(network[i]->ip, new_peer->ip) == 0 && 
            network[i]->port == new_peer->port) {
            log_message(LOG_INFO, "Peer %s:%d eksisterer allerede i netværket", 
                        new_peer->ip, new_peer->port);
            pthread_mutex_unlock(&network_mutex);
            return;
        }
    }

    // Reallokér netværksliste
    network = realloc(network, (peer_count + 1) * sizeof(NetworkAddress_t*));
    if (network == NULL) {
        log_message(LOG_ERROR, "Kunne ikke allokere hukommelse til netværksliste");
        pthread_mutex_unlock(&network_mutex);
        return;
    }

    network[peer_count] = malloc(sizeof(NetworkAddress_t));
    if (network[peer_count] == NULL) {
        log_message(LOG_ERROR, "Kunne ikke allokere hukommelse til ny peer");
        pthread_mutex_unlock(&network_mutex);
        return;
    }

    memcpy(network[peer_count], new_peer, sizeof(NetworkAddress_t));
    
    log_message(LOG_INFO, "Ny peer tilføjet: %s:%d", new_peer->ip, new_peer->port);

    // Skal vi informere andre peers? (kun hvis der fandtes nogen i forvejen)
    if (peer_count > 0) {
        should_inform = 1;
    }

    peer_count++;

    pthread_mutex_unlock(&network_mutex);

    // VIGTIGT: kald først inform_network_about_new_peer EFTER vi har låst op
    if (should_inform) {
        inform_network_about_new_peer(new_peer);
    }
}


/*
 * Function to act as thread for all required client interactions. This thread 
 * will be run concurrently with the server_thread. It will start by requesting
 * the IP and port for another peer to connect to. Once both have been provided
 * the thread will register with that peer and expect a response outlining the
 * complete network. The user will then be prompted to provide a file path to
 * retrieve. This file request will be sent to a random peer on the network.
 * This request/retrieve interaction is then repeated forever.
 */ 

// Funktion til at vælge en tilfældig peer
NetworkAddress_t* select_random_peer(void) {
    if (peer_count == 0) return NULL;
    
    pthread_mutex_lock(&network_mutex);
    int random_index = rand() % peer_count;
    NetworkAddress_t* selected_peer = network[random_index];
    pthread_mutex_unlock(&network_mutex);
    
    return selected_peer;
}

NetworkAddress_t* select_non_self_peer(void) {
    pthread_mutex_lock(&network_mutex);
    NetworkAddress_t* result = NULL;

    for (uint32_t i = 0; i < peer_count; i++) {
        if (network[i]->port != my_address->port) {
            result = network[i];
            break; // tag den første peer der ikke er os selv
        }
    }

    pthread_mutex_unlock(&network_mutex);
    return result;
}


void* client_thread(void* arg __attribute__((unused))) {
    char peer_ip[IP_LEN];
    char peer_port[PORT_STR_LEN];
    int sock;
    struct sockaddr_in server_addr;
    RequestHeader_t request_header;
    ReplyHeader_t reply_header;

    // --- Læs bootstrap-peer (typisk Python-peer) ---
    fprintf(stdout, "Enter peer IP to connect to: ");
    scanf("%16s", peer_ip);
    for (int i = strlen(peer_ip); i < IP_LEN; i++) {
        peer_ip[i] = '\0';
    }

    fprintf(stdout, "Enter peer port to connect to: ");
    scanf("%16s", peer_port);
    for (int i = strlen(peer_port); i < PORT_STR_LEN; i++) {
        peer_port[i] = '\0';
    }

    if (!is_valid_ip(peer_ip)) {
        log_message(LOG_ERROR, "Ugyldig IP-adresse: %s", peer_ip);
        return NULL;
    }

    // --- Opret forbindelse til bootstrap-peer ---
    sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) {
        log_message(LOG_ERROR, "Socket oprettelse fejlede: %s", strerror(errno));
        return NULL;
    }

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(atoi(peer_port));
    if (inet_pton(AF_INET, peer_ip, &server_addr.sin_addr) <= 0) {
        log_message(LOG_ERROR, "Ugyldig adresse konvertering: %s", peer_ip);
        close(sock);
        return NULL;
    }

    if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        log_message(LOG_ERROR, "Forbindelsesfejl til %s:%s - %s",
                    peer_ip, peer_port, strerror(errno));
        close(sock);
        return NULL;
    }

    printf("DEBUG: Connected to bootstrap peer %s:%s\n", peer_ip, peer_port);
    fflush(stdout);

    // --- Byg og send REGISTER-request ---
    memset(&request_header, 0, sizeof(request_header));
    memcpy(request_header.ip, my_address->ip, IP_LEN);
    request_header.port = htonl(my_address->port);
    request_header.command = htonl(COMMAND_REGISTER);
    request_header.length = htonl(0);
    memcpy(request_header.signature, my_address->signature, sizeof(hashdata_t));

    printf("DEBUG: Sending REGISTER request\n");
    fflush(stdout);

    if (send(sock, &request_header, sizeof(request_header), 0) < 0) {
        perror("Send failed");
        close(sock);
        return NULL;
    }

        printf("DEBUG: Waiting for REGISTER reply\n");
    fflush(stdout);

    // Python-format:
    // [4 length][4 status][4 block_num][4 block_count]
    // [32 block_hash][32 total_hash][body]

    uint32_t len_net;
    ssize_t got = recv(sock, &len_net, sizeof(len_net), 0);
    if (got <= 0) {
        perror("Receive length failed (REGISTER)");
        close(sock);
        return NULL;
    }
    if (got != sizeof(len_net)) {
        printf("Short read on REGISTER length: got %zd bytes\n", got);
        close(sock);
        return NULL;
    }

    uint32_t body_len = ntohl(len_net);

    uint32_t status_net, block_num_net, block_count_net;

    got = recv(sock, &status_net, sizeof(status_net), 0);
    if (got <= 0) {
        perror("Receive status failed (REGISTER)");
        close(sock);
        return NULL;
    }

    got = recv(sock, &block_num_net, sizeof(block_num_net), 0);
    if (got <= 0) {
        perror("Receive block_num failed (REGISTER)");
        close(sock);
        return NULL;
    }

    got = recv(sock, &block_count_net, sizeof(block_count_net), 0);
    if (got <= 0) {
        perror("Receive block_count failed (REGISTER)");
        close(sock);
        return NULL;
    }

    uint32_t status      = ntohl(status_net);
    uint32_t block_num   = ntohl(block_num_net);
    uint32_t block_count = ntohl(block_count_net);

    unsigned char block_hash[SHA256_HASH_SIZE];
    unsigned char total_hash[SHA256_HASH_SIZE];

    got = recv(sock, block_hash, SHA256_HASH_SIZE, 0);
    if (got <= 0) {
        perror("Receive block_hash failed (REGISTER)");
        close(sock);
        return NULL;
    }

    got = recv(sock, total_hash, SHA256_HASH_SIZE, 0);
    if (got <= 0) {
        perror("Receive total_hash failed (REGISTER)");
        close(sock);
        return NULL;
    }

    printf("DEBUG: Got REGISTER reply header\n");
    printf("DEBUG: REGISTER reply status = %u\n", status);

    if (status != STATUS_OK && status != STATUS_PEER_EXISTS) {
        printf("Registration failed with status: %u\n", status);
        close(sock);
        return NULL;
    }

    // Læs body = peer-liste
    unsigned char *body = NULL;
    if (body_len > 0) {
        body = malloc(body_len);
        if (!body) {
            perror("malloc for REGISTER body failed (client)");
            close(sock);
            return NULL;
        }

        size_t read_total = 0;
        while (read_total < body_len) {
            got = recv(sock, body + read_total, body_len - read_total, 0);
            if (got <= 0) {
                perror("Receive body failed (REGISTER)");
                free(body);
                close(sock);
                return NULL;
            }
            read_total += got;
        }
    }

    if (body_len % PEER_ADDR_LEN != 0) {
        printf("WARNING: body_len (%u) is not a multiple of PEER_ADDR_LEN (%d)\n",
               body_len, PEER_ADDR_LEN);
    }

    uint32_t peer_count_received = (PEER_ADDR_LEN > 0)
        ? (body_len / PEER_ADDR_LEN)
        : 0;

    printf("DEBUG: reply body_len (bytes) = %u\n", body_len);
    printf("DEBUG: PEER_ADDR_LEN = %d\n", PEER_ADDR_LEN);
    printf("DEBUG: expecting %u peers in list\n", peer_count_received);
    fflush(stdout);

    for (uint32_t i = 0; i < peer_count_received; i++) {
        unsigned char *base = body + i * PEER_ADDR_LEN;

        NetworkAddress_t peer;
        memset(&peer, 0, sizeof(peer));

        // IP (16)
        memcpy(peer.ip, base, IP_LEN);
        peer.ip[IP_LEN-1] = '\0';

        // port (4, net → host)
        uint32_t port_be;
        memcpy(&port_be, base + 16, 4);
        peer.port = ntohl(port_be);

        // signature (32)
        memcpy(peer.signature, base + 20, SHA256_HASH_SIZE);

        // salt (16)
        memcpy(peer.salt, base + 52, SALT_LEN);

        printf("DEBUG: received peer %s:%d\n", peer.ip, peer.port);
        add_peer_to_network(&peer);
    }

    if (body) {
        free(body);
    }

    printf("DEBUG: finished reading peer list. Global peer_count=%u\n", peer_count);
    fflush(stdout);

    // Færdig med bootstrap-connection
    close(sock);


    // --- FIL-RETRIEVAL LOOP ---
    while (1) {
        char filename[PATH_LEN];

        printf("Enter filename to retrieve:\n");
        fflush(stdout);

        if (scanf("%127s", filename) != 1) {
            printf("Input error, exiting client_thread.\n");
            break;
        }

        NetworkAddress_t* target_peer = select_non_self_peer();
        if (target_peer == NULL) {
            printf("No peers available to retrieve file.\n");
            continue;
        }

        printf("Trying to retrieve '%s' from %s:%d\n",
               filename, target_peer->ip, target_peer->port);
        fflush(stdout);

        int fsock = socket(AF_INET, SOCK_STREAM, 0);
        if (fsock < 0) {
            perror("Socket creation failed");
            continue;
        }

        struct sockaddr_in fetch_addr;
        fetch_addr.sin_family = AF_INET;
        fetch_addr.sin_port = htons(target_peer->port);
        if (inet_pton(AF_INET, target_peer->ip, &fetch_addr.sin_addr) <= 0) {
            perror("inet_pton failed");
            close(fsock);
            continue;
        }

        if (connect(fsock, (struct sockaddr *)&fetch_addr, sizeof(fetch_addr)) < 0) {
            perror("Connection failed");
            close(fsock);
            continue;
        }

        // Byg RETRIEVE-request
        RequestHeader_t req;
        memset(&req, 0, sizeof(req));
        memcpy(req.ip, my_address->ip, IP_LEN);
        req.port = htonl(my_address->port);
        memcpy(req.signature, my_address->signature, sizeof(hashdata_t));
        req.command = htonl(COMMAND_RETRIEVE);

        uint32_t filename_len = (uint32_t)strlen(filename);
        req.length = htonl(filename_len);

        if (send(fsock, &req, sizeof(req), 0) < 0) {
            perror("Send RETRIEVE header failed");
            close(fsock);
            continue;
        }

        if (send(fsock, filename, filename_len, 0) < 0) {
            perror("Send filename failed");
            close(fsock);
            continue;
        }

                // Modtag svar i Python-format:
        // [4 length][4 status][4 block_num][4 block_count]
        // [32 block_hash][32 total_hash][body]

        FILE* output_file = fopen(filename, "wb");
        if (!output_file) {
            perror("Could not open output file");
            close(fsock);
            continue;
        }

        uint32_t blocks_received = 0;
        uint32_t expected_blocks = 0;
        int first_block = 1;
        int failed = 0;

        while (1) {
            uint32_t len_net;
            ssize_t got = recv(fsock, &len_net, sizeof(len_net), 0);
            if (got <= 0) {
                perror("Receive length failed");
                failed = 1;
                break;
            }
            if (got != sizeof(len_net)) {
                printf("Short read on length: got %zd bytes\n", got);
                failed = 1;
                break;
            }

            uint32_t body_len = ntohl(len_net);
            if (body_len > MAX_MSG_LEN) {
                printf("Invalid block size: %u\n", body_len);
                failed = 1;
                break;
            }

            uint32_t status_net, block_num_net, block_count_net;
            got = recv(fsock, &status_net, sizeof(status_net), 0);
            if (got <= 0) {
                perror("Receive status failed");
                failed = 1;
                break;
            }

            got = recv(fsock, &block_num_net, sizeof(block_num_net), 0);
            if (got <= 0) {
                perror("Receive block_num failed");
                failed = 1;
                break;
            }

            got = recv(fsock, &block_count_net, sizeof(block_count_net), 0);
            if (got <= 0) {
                perror("Receive block_count failed");
                failed = 1;
                break;
            }

            uint32_t status      = ntohl(status_net);
            uint32_t block_num   = ntohl(block_num_net);
            uint32_t block_count = ntohl(block_count_net);

            unsigned char block_hash[SHA256_HASH_SIZE];
            unsigned char total_hash[SHA256_HASH_SIZE];

            got = recv(fsock, block_hash, SHA256_HASH_SIZE, 0);
            if (got <= 0) {
                perror("Receive block_hash failed");
                failed = 1;
                break;
            }

            got = recv(fsock, total_hash, SHA256_HASH_SIZE, 0);
            if (got <= 0) {
                perror("Receive total_hash failed");
                failed = 1;
                break;
            }

            if (status != STATUS_OK) {
                printf("File retrieval failed with status: %u\n", status);
                failed = 1;
                break;
            }

            if (first_block) {
                expected_blocks = block_count;
                first_block = 0;
                // valgfrit: printf("Expecting %u blocks\n", expected_blocks);
            }

            char block_buffer[MAX_MSG_LEN];

            if (body_len > 0) {
                got = recv(fsock, block_buffer, body_len, 0);
                if (got != (ssize_t)body_len) {
                    perror("Receive block data failed");
                    failed = 1;
                    break;
                }

                fwrite(block_buffer, 1, body_len, output_file);
            }

            blocks_received++;

            if (blocks_received >= expected_blocks) {
                // Vi har nu modtaget alle blokke
                break;
            }
        }

        fclose(output_file);

        if (!failed && blocks_received > 0) {
            printf("File %s retrieved successfully.\n", filename);
        } else {
            printf("File %s retrieval failed.\n", filename);
        }

        close(fsock);

    }

    return NULL;
}


/*
 * Function to act as basis for running the server thread. This thread will be
 * run concurrently with the client thread, but is infinite in nature.
 */
void* server_thread(void* arg __attribute__((unused))) {
    int server_sock, client_sock;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_len = sizeof(client_addr);
    RequestHeader_t request_header;
    ReplyHeader_t reply_header;

    // Opret server socket
    server_sock = socket(AF_INET, SOCK_STREAM, 0);
    if (server_sock < 0) {
        perror("Server socket creation failed");
        return NULL;
    }

    // Forbered server adresse
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(my_address->port);

    // Bind socket
    if (bind(server_sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("Bind failed");
        close(server_sock);
        return NULL;
    }

    // Lyt efter forbindelser
    if (listen(server_sock, 5) < 0) {
        perror("Listen failed");
        close(server_sock);
        return NULL;
    }

    while (1) {
        // Accepter klient-forbindelser
        client_sock = accept(server_sock, (struct sockaddr *)&client_addr, &client_len);
        if (client_sock < 0) {
            perror("Accept failed");
            continue;
        }

        // Modtag request-header
        if (recv(client_sock, &request_header, sizeof(request_header), 0) <= 0) {
            perror("Receive failed");
            close(client_sock);
            continue;
        }

        uint32_t command = ntohl(request_header.command);
        memset(&reply_header, 0, sizeof(reply_header));

                if (command == COMMAND_REGISTER) {
            // Build body = liste af peers i netværket.
            // Vi sender:
            //   - først os selv (my_address)
            //   - derefter alle allerede kendte peers i network[]
            uint32_t entries = 1 + peer_count; // os selv + kendte peers
            size_t body_len = entries * PEER_ADDR_LEN;

            unsigned char *body = malloc(body_len);
            if (!body) {
                perror("malloc for REGISTER body failed");
                close(client_sock);
                continue;
            }

            // Helper macro til at pakke 1 peer
            #define PACK_PEER(ptr, peerptr) \
                memcpy((ptr), (peerptr)->ip, IP_LEN); \
                do { uint32_t port_be = htonl((peerptr)->port); \
                    memcpy((ptr)+16, &port_be, 4); } while(0); \
                memcpy((ptr)+20, (peerptr)->signature, SHA256_HASH_SIZE); \
                memcpy((ptr)+52, (peerptr)->salt, SALT_LEN);

            // Pak først os selv
            unsigned char *ptr = body;
            PACK_PEER(ptr, my_address);

            // Pak resten
            pthread_mutex_lock(&network_mutex);
            for (uint32_t i = 0; i < peer_count; i++) {
                PACK_PEER(body + (i+1)*PEER_ADDR_LEN, network[i]);
            }
            pthread_mutex_unlock(&network_mutex);


            // total_hash = SHA256 over hele body (peer-liste)
            hashdata_t total_hash;
            get_data_sha(
                (const char *)body,
                total_hash,
                body_len,
                SHA256_HASH_SIZE
            );

            // Vi sender REGISTER-svaret som én blok i Python-format:
            // [len][status][block_num=0][block_count=1][block_hash][total_hash][body]
            if (send_reply_block(
                    client_sock,
                    STATUS_OK,                  // status
                    0,                          // block_num
                    1,                          // block_count
                    body,                       // body pointer (peer-liste)
                    (uint32_t)body_len,         // body længde
                    total_hash                  // total_hash
                ) != 0) {
                fprintf(stderr, "send_reply_block REGISTER failed\n");
                free(body);
                close(client_sock);
                continue;
            }

            free(body);

            // Til sidst: tilføj den nye peer (Python) til vores netværk,
            // så fremtidige REGISTER kan give den videre til andre.
            NetworkAddress_t new_peer;
            memcpy(new_peer.ip, request_header.ip, IP_LEN);
            new_peer.port = ntohl(request_header.port);
            memcpy(new_peer.signature, request_header.signature, sizeof(hashdata_t));
            add_peer_to_network(&new_peer);
        }


        else if (command == COMMAND_RETRIEVE) {
            char filename[PATH_LEN];

            // Læs længden af filnavn (network → host)
            uint32_t filename_len = ntohl(request_header.length);
            if (filename_len == 0 || filename_len >= PATH_LEN) {
                reply_header.status = htonl(STATUS_BAD_REQUEST);
                send(client_sock, &reply_header, sizeof(reply_header), 0);
                close(client_sock);
                continue;
            }

            // Læs filnavnet
            ssize_t got = recv(client_sock, filename, filename_len, 0);
            if (got != (ssize_t)filename_len) {
                reply_header.status = htonl(STATUS_BAD_REQUEST);
                send(client_sock, &reply_header, sizeof(reply_header), 0);
                close(client_sock);
                continue;
            }

            filename[filename_len] = '\0';

            FILE* file = fopen(filename, "rb");
            if (file == NULL) {
                // Fejl: filen findes ikke / kan ikke åbnes
                // (her sender vi stadig bare en simpel header til C-klienter)
                reply_header.status = htonl(STATUS_BAD_REQUEST);
                reply_header.length = htonl(0);
                if (send(client_sock, &reply_header, sizeof(reply_header), 0) < 0) {
                    perror("Send RETRIEVE error reply failed");
                }
                close(client_sock);
                continue;
            }

            // Bestem filstørrelse
            fseek(file, 0, SEEK_END);
            long file_size = ftell(file);
            rewind(file);

            if (file_size < 0) {
                perror("ftell failed");
                fclose(file);
                close(client_sock);
                continue;
            }

            // Læs hele filen ind i memory for at kunne lave total_hash
            unsigned char *file_data = malloc((size_t)file_size);
            if (!file_data) {
                perror("malloc for file_data failed");
                fclose(file);
                close(client_sock);
                continue;
            }

            size_t read_bytes = fread(file_data, 1, (size_t)file_size, file);
            if (read_bytes != (size_t)file_size) {
                perror("fread failed");
                free(file_data);
                fclose(file);
                close(client_sock);
                continue;
            }
            fclose(file);  // Vi bruger nu file_data i stedet

            // total_hash = SHA256 over hele filen
            hashdata_t total_hash;
            get_data_sha((const char *)file_data, total_hash, (size_t)file_size, SHA256_HASH_SIZE);

            // Max body per blok = MAX_MSG_LEN - 80 (80 header bytes)
            uint32_t max_body = MAX_MSG_LEN - 80;
            uint32_t block_count = (file_size == 0)
                ? 1
                : (uint32_t)(((file_size - 1) / max_body) + 1);

            size_t offset_bytes = 0;

            for (uint32_t block = 0; block < block_count; block++) {
                uint32_t remaining = (uint32_t)(file_size - offset_bytes);
                uint32_t body_len = (remaining > max_body) ? max_body : remaining;

                // Håndter tom fil: send én blok med body_len = 0
                if (file_size == 0) {
                    body_len = 0;
                }

                int ok = send_reply_block(
                    client_sock,
                    STATUS_OK,
                    block,
                    block_count,
                    file_data + offset_bytes,
                    body_len,
                    total_hash
                );

                if (ok != 0) {
                    perror("send_reply_block failed");
                    break;
                }

                offset_bytes += body_len;
            }

            free(file_data);
        }
        else if (command == COMMAND_INFORM) {
            NetworkAddress_t new_peer;
            memcpy(new_peer.ip, request_header.ip, IP_LEN);
            new_peer.port = ntohl(request_header.port);
            memcpy(new_peer.signature, request_header.signature, sizeof(hashdata_t));

            add_peer_to_network(&new_peer);
            // Ingen response nødvendig for INFORM
        }
        else {
            // Uventet kommando
            reply_header.status = htonl(STATUS_MALFORMED);
            send(client_sock, &reply_header, sizeof(reply_header), 0);
        }

        close(client_sock);
    }

    // Vi kommer aldrig herned i praksis
    close(server_sock);
    return NULL;
}

int main(int argc, char **argv) {
    // Users should call this script with a single argument describing what 
    // config to use
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <IP> <PORT>\n", argv[0]);
        exit(EXIT_FAILURE);
    } 

    my_address = (NetworkAddress_t*)malloc(sizeof(NetworkAddress_t));
    memset(my_address->ip, '\0', IP_LEN);
    memcpy(my_address->ip, argv[1], strlen(argv[1]));
    my_address->port = atoi(argv[2]);

    if (!is_valid_ip(my_address->ip)) {
        fprintf(stderr, ">> Invalid peer IP: %s\n", my_address->ip);
        exit(EXIT_FAILURE);
    }
    
    if (!is_valid_port(my_address->port)) {
        fprintf(stderr, ">> Invalid peer port: %d\n", 
            my_address->port);
        exit(EXIT_FAILURE);
    }

    char password[PASSWORD_LEN];
    fprintf(stdout, "Create a password to proceed: ");
    scanf("%16s", password);

    // Clean up password string as otherwise some extra chars can sneak in.
    for (int i = strlen(password); i < PASSWORD_LEN; i++) {
        password[i] = '\0';
    }

    // Most correctly, we should randomly generate our salts, but this can make
    // repeated testing difficult so feel free to use the hard coded salt below
    char salt[SALT_LEN+1] = "0123456789ABCDEF\0";
    //generate_random_salt(salt);
    memcpy(my_address->salt, salt, SALT_LEN);

        // Beregn min egen signature = SHA256(password + salt)
    hashdata_t my_signature;
    char salted_password[PASSWORD_LEN + SALT_LEN + 1];

    // Som i Python: "password" efterfulgt af "salt"
    snprintf(
        salted_password,
        sizeof(salted_password),
        "%s%s",
        password,
        my_address->salt
    );

    get_data_sha(
        salted_password,
        my_signature,
        strlen(salted_password),
        SHA256_HASH_SIZE
    );

    // Gem signaturen i my_address, så vi kan bruge den i alle requests
    memcpy(my_address->signature, my_signature, sizeof(hashdata_t));

    // Tilføj netværks-vedligeholdelsestråd
    pthread_t maintenance_thread_id;
    pthread_t client_thread_id;
    pthread_t server_thread_id;
    
    // Setup the client and server threads 
    pthread_create(&maintenance_thread_id, NULL, network_maintenance_thread, NULL);
    pthread_create(&client_thread_id, NULL, client_thread, NULL);
    pthread_create(&server_thread_id, NULL, server_thread, NULL);

    // Wait for them to complete. 
    pthread_join(maintenance_thread_id, NULL);
    pthread_join(client_thread_id, NULL);
    pthread_join(server_thread_id, NULL);

    exit(EXIT_SUCCESS);
}
