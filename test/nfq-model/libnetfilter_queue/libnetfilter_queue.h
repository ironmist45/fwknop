/* Test-only declaration model, checked against the native NFQ interface.
 * Neither this header nor its test doubles is part of the product build.
 */
#ifndef FWKNOP_TEST_NFQ_MODEL_H
#define FWKNOP_TEST_NFQ_MODEL_H
#include <stdint.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>

struct nfnl_handle;
struct nfq_handle;
struct nfq_q_handle;
struct nfq_data;
typedef int nfq_callback(struct nfq_q_handle *, struct nfgenmsg *,
        struct nfq_data *, void *);

struct nfq_handle *nfq_open(void);
int nfq_close(struct nfq_handle *);
int nfq_bind_pf(struct nfq_handle *, uint16_t);
int nfq_unbind_pf(struct nfq_handle *, uint16_t);
struct nfq_q_handle *nfq_create_queue(struct nfq_handle *, uint16_t,
        nfq_callback *, void *);
int nfq_destroy_queue(struct nfq_q_handle *);
int nfq_handle_packet(struct nfq_handle *, char *, int);
int nfq_set_mode(struct nfq_q_handle *, uint8_t, unsigned int);
struct nfnl_handle *nfq_nfnlh(struct nfq_handle *);
int nfnl_fd(struct nfnl_handle *);
struct nfqnl_msg_packet_hdr *nfq_get_msg_packet_hdr(struct nfq_data *);
int nfq_get_payload(struct nfq_data *, unsigned char **);
int nfq_set_verdict(struct nfq_q_handle *, uint32_t, uint32_t, uint32_t,
        const unsigned char *);
#endif
