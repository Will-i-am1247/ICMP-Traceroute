#include "traceroute.h"
#include <arpa/inet.h>
#include <iostream>
#include <cstring>
#include <unistd.h>
#include <cstdlib>
#include <netinet/ip_icmp.h>
#include <netinet/ip.h>
#include <sys/time.h>
#include <sys/socket.h>

#define PAYLOAD_SIZE 30
#define RECV_BUF_SIZE 1024
#define TIMEOUT_SEC 5

// ****************************************************************************
// * Compute the Internet Checksum over an arbitrary buffer.
// * (written with the help of ChatGPT 3.5 for students)
// ****************************************************************************
uint16_t checksum(unsigned short *buffer, int size) {
    unsigned long sum = 0;
    while (size > 1) {
        sum += *buffer++;
        size -= 2;
    }
    if (size == 1) {
        sum += *(unsigned char *)buffer;
    }
    sum = (sum >> 16) + (sum & 0xFFFF);
    sum += (sum >> 16);
    return (unsigned short)(~sum);
}
//fill in IP header
void fill_in_IP_header(char *packet, uint32_t destIP, int ttl) {
    struct iphdr *ip = (struct iphdr *)packet;
    ip->version = 4;
    ip->ihl = 5;
    ip->tos = 0;
    ip->tot_len = 64;
    ip->id = 0;
    ip->frag_off = 0;
    ip->ttl = ttl;
    ip->protocol = IPPROTO_ICMP;
    ip->check = 0;
    ip->saddr = 0;
    ip->daddr = destIP;
    ip->check = 0;
}

//fill in ICMP header
void fill_in_ICMP_header(char *packet) {
    struct icmphdr *icmp = (struct icmphdr *)(packet + sizeof(struct iphdr));
    icmp->type = ICMP_ECHO;
    icmp->code = 0;
    icmp->checksum = 0;
    icmp->un.echo.id = 0;
    icmp->un.echo.sequence = 0;
    icmp->checksum = 0;
}

char *buildDatagram(uint32_t destIP, int ttl) {
    int length = sizeof(struct iphdr) + sizeof(struct icmphdr) + PAYLOAD_SIZE;
    char *packet = new char[length]();
    if (!packet) {
        std::cerr << "Failed to allocate memory for packet" << std::endl;
        exit(EXIT_FAILURE);
    }

    fill_in_IP_header(packet, destIP, ttl);
    fill_in_ICMP_header(packet);
    memset(packet + sizeof(struct iphdr) + sizeof(struct icmphdr), 'A', PAYLOAD_SIZE);
    return packet;
}

int main(int argc, char *argv[]) {
  std::string destIP;

  // ********************************************************************
  // * Process the command line arguments
  // ********************************************************************
  int opt = 0;
  while ((opt = getopt(argc,argv,"d:v:")) != -1) {

    switch (opt) {
    case 'd':
      destIP = optarg;
      break;
    case 'v':
      LOG_LEVEL = atoi(optarg);;
      break;
    case ':':
    case '?':
    default:
      std::cout << "useage: " << argv[0] << " -d [destination ip] -v [Log Level]" << std::endl;
      exit(-1);
    }
  }


    char recv_buf[RECV_BUF_SIZE];
    char respondent_ip[INET_ADDRSTRLEN];
    int ttl = 2;

    uint32_t DESTINATION_ADDR = inet_addr(destIP.c_str());

    //create send and receive 
    int sendFD = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    int receiveFD = socket(AF_INET, SOCK_RAW, IPPROTO_ICMP);
    if (sendFD == -1 || receiveFD == -1) {
        perror("socket");
        return -1;
    }
    
    struct sockaddr_in dest_addr;
    memset(&dest_addr, 0, sizeof(dest_addr));
    dest_addr.sin_family = AF_INET;
    dest_addr.sin_addr.s_addr = DESTINATION_ADDR;

    //step 6
    while (ttl <= 31) {
        char *send_buf = buildDatagram(DESTINATION_ADDR, ttl);
        //set ttl val
        if (setsockopt(sendFD, IPPROTO_IP, IP_TTL, &ttl, sizeof(ttl)) == -1) {
            perror("setsockopt");
            delete[] send_buf;
            return -1;
        }
        //send the packet
        if (sendto(sendFD, send_buf, sizeof(struct iphdr) + sizeof(struct icmphdr) + PAYLOAD_SIZE, 0,
                   (struct sockaddr *)&dest_addr, sizeof(dest_addr)) == -1) {
            perror("sendto");
            delete[] send_buf;
            return -1;
        }

        //need sets fro receiv vals
        struct timeval timeout = {TIMEOUT_SEC, 0};
        fd_set readFDSet;
        FD_ZERO(&readFDSet);
        FD_SET(receiveFD, &readFDSet);
        
        //wait to see for responses
        if (select(receiveFD + 1, &readFDSet, nullptr, nullptr, &timeout) > 0) {
            struct sockaddr_in recv_addr;
            socklen_t address_len = sizeof(recv_addr);
            if (recvfrom(receiveFD, recv_buf, RECV_BUF_SIZE, 0, (struct sockaddr *)&recv_addr, &address_len) > 0) {
                inet_ntop(AF_INET, &recv_addr.sin_addr, respondent_ip, INET_ADDRSTRLEN);
                struct iphdr *ip = (struct iphdr *)recv_buf;
                struct icmphdr *icmp = (struct icmphdr *)(recv_buf + ip->ihl * 4);

                if (icmp->type == ICMP_ECHOREPLY) {
                    std::cout << "Reached destination: " << respondent_ip << std::endl;
                    delete[] send_buf;
                    break;
                } else if (icmp->type == ICMP_TIME_EXCEEDED) {
                    std::cout << "TTL " << ttl << ": " << respondent_ip << std::endl;
                }
            }
        } else {
            std::cout << "TTL " << ttl << ": Request timed out." << std::endl;
        }

        delete[] send_buf;
        ttl++;
    }

    close(sendFD);
    close(receiveFD);
    return 0;
}

