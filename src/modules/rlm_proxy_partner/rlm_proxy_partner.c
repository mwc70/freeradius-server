/*
 *   This program is free software; you can redistribute it and/or modify
 *   it under the terms of the GNU General Public License as published by
 *   the Free Software Foundation; either version 2 of the License, or
 *   (at your option) any later version.
 *
 *   This program is distributed in the hope that it will be useful,
 *   but WITHOUT ANY WARRANTY; without even the implied warranty of
 *   MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *   GNU General Public License for more details.
 *
 *   You should have received a copy of the GNU General Public License
 *   along with this program; if not, write to the Free Software
 *   Foundation, Inc., 51 Franklin St, Fifth Floor, Boston, MA 02110-1301, USA
 *
 */

/**
 * $Id$
 * @file rlm_proxy_partner.c
 * @brief Perform proxy "partner" functions.
 *
 * @copyright 2000, 2026 The FreeRADIUS server projectss
 */
RCSID("$Id$")

#include "proxy_partner_data.h"

#include <mqueue.h>
#include <sys/wait.h>

#include <freeradius-devel/radiusd.h>
#include <freeradius-devel/modules.h>

/*
 *	The instance data for proxy_partner.
 */
typedef struct rlm_proxy_partner_t {
	bool 			issue_disconnects;	//!< Issue asynchronous disconnect requests: yes/no
	bool			inspect_acct_reqs;  //!< Inspect accounting requests: yes/no

	char const		*rq_name;		    //!< The request message queue name for proxy_partner module and appplication IPC
	char const		*iq_name;		    //!< The indication message queue name for proxy_partner module and appplication IPC

	mqd_t 			rq;				    //!< The request message queue descriptor
	mqd_t 			iq;				    //!< The indication message queue descriptor

	char const		*disconnect_locn;	//!< The path to the disconnect script, including its name, below
	char const		*disconnect_name;   //!< The name of the disconnect script
	char const		*secret;		    //!< The secret for issuing dicsonnect requessts to the proxy host
	char const		*proxy_host;		//!< The proxy host

	pthread_t 		iq_thread_id;
} rlm_proxy_partner_t;

/*
 *	A mapping of configuration file names to internal variables.
 */
static const CONF_PARSER module_config[] = {
	{ "issue_disconnects", FR_CONF_OFFSET(PW_TYPE_BOOLEAN, rlm_proxy_partner_t, issue_disconnects), "no" },
	{ "inspect_acct_reqs", FR_CONF_OFFSET(PW_TYPE_BOOLEAN, rlm_proxy_partner_t, inspect_acct_reqs), "no" },
	{ "rq_name", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_proxy_partner_t, rq_name), "/partner_req_mq" },
	{ "iq_name", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_proxy_partner_t, iq_name), "/partner_ind_mq" },
	{ "disconnect_locn", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_proxy_partner_t, disconnect_locn), "/usr/bin/raddisconnect" },
	{ "disconnect_name", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_proxy_partner_t, disconnect_name), "raddisconnect" },
	{ "secret", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_proxy_partner_t, secret), "" },
	{ "proxy_host", FR_CONF_OFFSET(PW_TYPE_STRING, rlm_proxy_partner_t, proxy_host), "localhost" },
	CONF_PARSER_TERMINATOR
};

static int read_disconnect_message(unsigned char *buf, unsigned int buf_len, char **user_name, address_set *set)
{
    unsigned char *tlv_data = buf;
    unsigned int tlv_len = buf_len;

	unsigned char type;
    unsigned char length;
    unsigned char *value;

	unsigned char message_type;

    bool type_read = false;
    bool name_read = false;

    int rc = 0;
    while (tlv_len > TLV_HDR_LEN && !rc)
    {
        rc = get_tlv(&tlv_data, &tlv_len, &type, &length, &value);
        if (rc != 0)
        {
            fprintf(stderr, "TLV message buffer over/underflow\n");
            return 1;
        }

        switch (type)
        {
            case PT_TYPE_CODE:
				message_type = *value;
				type_read = true;
                break;

            case PT_TYPE_USER_NAME:
				*user_name = (char *)value;
				name_read = true;
                break;

            case PT_TYPE_NAS_PORT:
                set->nas_port = *((unsigned int*) value);
                break;

            case PT_TYPE_NAS_IPV4_ADDR:
            case PT_TYPE_NAS_IPV6_ADDR:
            {
                set->ip_addr = value;
                set->ip_addr_len = length;
                break;
            }

            case PT_TYPE_ACCT_SESSION_ID:
                set->acct_session_id = (char *)value;
                break;

            case PT_TYPE_STATION_ID:
                set->station_id = (char *)value;
                break;

            default:
                // Ignore unknown TLV
                break;
        }
    }

    if (tlv_len != 0)
    {
        ERROR("Corrupted or incomplete TLV message buffer");
        return 1;
    }

    if (!type_read || !name_read || message_type != PW_CODE_DISCONNECT_REQUEST)
    {
        ERROR("Missing disconnect type code or username TLVs in received indication");
        return 1;
    }

	return 0;
}

static int iq_proceess_message(rlm_proxy_partner_t *inst, char *msg, size_t msg_len)
{
	address_set set;
	set.acct_session_id = NULL;
	set.station_id = NULL;
	set.ip_addr = NULL;
	set.ip_addr_len = 0;
	set.nas_port = INT_MAX;

	char *user_name;
	if (read_disconnect_message((unsigned char *)msg, msg_len, &user_name, &set)) {
		return 1;
	}

	pid_t pid = fork();
    if (pid < 0) {
		ERROR("rlm_proxy_partner: fork() failed");
        return 1;
    }

    if (pid == 0) {

        // Child Process: script arguments
		const char *args[] = {inst->disconnect_name, user_name, inst->secret, inst->proxy_host, NULL, NULL, NULL, NULL, NULL};
        int idx = 4;

        if (set.ip_addr_len == sizeof(struct in_addr)) {

			// For now, just handle IPv4 addresses
			char ip_addr[16];
			snprintf(ip_addr, sizeof(ip_addr), "%d.%d.%d.%d",
				set.ip_addr[0],
				set.ip_addr[1],
				set.ip_addr[2],
				set.ip_addr[3]
			);
            args[idx++] = ip_addr;

			if (set.nas_port != INT_MAX) {

                char port[16];
				snprintf(port, sizeof(port), "%u", set.nas_port);
                args[idx++] = port;

				if (set.acct_session_id) {
                    args[idx++] = set.acct_session_id;
                    args[idx++] = set.station_id;
				}
			}
		}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wcast-qual"
        execv(inst->disconnect_locn, (char * const*)args);
#pragma GCC diagnostic pop

        // execv only returns if it fails
		ERROR("rlm_proxy_partner: execv() failed");
        return 1;

    } else {
		// Parent Process: wait for raddisconnect to finish
        int status;
        waitpid(pid, &status, 0);
        printf("Message dispatched by rlm_proxy_partner child process.\n");
    }

    return 0;
}

// !@MC: todo Signal thread termination.
static void *iq_handler_thread(void *arg)
{
    int rcv_len;
    char msg[MAX_PROTO_BUF_SIZE];

    rlm_proxy_partner_t *inst = (rlm_proxy_partner_t *)arg;

    while (true) {
        if ((rcv_len = mq_receive(inst->iq, msg, MAX_PROTO_BUF_SIZE, NULL)) == -1) {
    		ERROR("rlm_proxy_partner: mq_receive on MSQ %s failed (TID: %lu)", inst->iq_name, inst->iq_thread_id);
            break;
        }

		if (iq_proceess_message(inst, msg, rcv_len) != 0) {
			ERROR("rlm_proxy_partner: Failed to process message on MSQ %s", inst->iq_name);
            break;
		}
    }

    return NULL;
}

static int mod_bootstrap(UNUSED CONF_SECTION *conf, void *instance)
{
	rlm_proxy_partner_t *inst = instance;

	WARN("rlm_proxy_partner: Bootstrapped(%d)", inst->issue_disconnects);

	return 0;
}

static int mod_instantiate(UNUSED CONF_SECTION *conf, void *instance)
{
	rlm_proxy_partner_t *inst = instance;

	if (!inst->rq_name) {
		ERROR("rlm_proxy_partner: request queue name undefined");
		return -1;
	};

	inst->rq = mq_open(inst->rq_name, O_RDWR, 0644, NULL);
	if (inst->rq == (mqd_t)-1) {
		ERROR("rlm_proxy_partner: mq_open on MSQ %s failed", inst->rq_name);
        return -1;
    }

	if (inst->issue_disconnects) {
		if (!inst->iq_name) {
			ERROR("rlm_proxy_partner: indication queue name undefined");
			return -1;
		};

		inst->iq = mq_open(inst->iq_name, O_RDWR, 0644, NULL);
		if (inst->iq == (mqd_t)-1) {
			ERROR("rlm_proxy_partner: mq_open on MSQ %s failed", inst->iq_name);
			return -1;
		}

		int rcode = pthread_create(&inst->iq_thread_id, 0, iq_handler_thread, inst);
		if (rcode != 0) {
			ERROR("rlm_proxy_partner: pthread_create() failed - %d\n", rcode);
			return -1;
		}
	}

	WARN("rlm_proxy_partner: Instantiated");

	return 0;
}

static int extract_username(REQUEST *request, RADIUS_PACKET *packet, const char **addr, unsigned int *length)
{
	VALUE_PAIR *username;

	if (request->username) {
		username = request->username;
	} else {
		username = fr_pair_find_by_num(packet->vps, PW_USER_NAME, 0, TAG_ANY);
	}

	if (username) {
		*addr = username->vp_strvalue;
		*length = strlen(username->vp_strvalue) + 1;
	} else {
		*length = 0;
	}

	return *length < 0x100 ? 0 : 1;
}

static int extract_nas_ip_addr(RADIUS_PACKET *request_packet, RADIUS_PACKET *packet, const unsigned char **addr, unsigned int *length)
{
	VALUE_PAIR *nas;

	switch (request_packet->src_ipaddr.af) {
	case AF_INET:
		nas = fr_pair_find_by_num(packet->vps, PW_NAS_IP_ADDRESS, 0, TAG_ANY);
		if (nas) {
			*addr = (const unsigned char *)&nas->vp_ipaddr;
			*length = sizeof(nas->vp_ipaddr);
		} else {
			*length = 0;
		}
		break;

	case AF_INET6:
		nas = fr_pair_find_by_num(packet->vps, PW_NAS_IPV6_ADDRESS, 0, TAG_ANY);
		if (nas) {
			*addr = (const unsigned char *)&nas->vp_ipv6addr;
			*length = sizeof(nas->vp_ipv6addr);
		} else {
			*length = 0;
		}
		break;

	default:
		return 1;
	}

	return *length < 0x100 ? 0 : 1;
}

static int extract_nas_port(RADIUS_PACKET *packet, const unsigned char **addr, unsigned int *length)
{
	VALUE_PAIR *nas_port = fr_pair_find_by_num(packet->vps, PW_NAS_PORT, 0, TAG_ANY);

	if (nas_port) {
		*addr = (const unsigned char *)&nas_port->vp_integer;
		*length = sizeof(nas_port->vp_integer);
	} else {
		*length = 0;
	}

	return *length < 0x100 ? 0 : 1;
}

static int extract_acct_session(RADIUS_PACKET *packet, const char **addr, unsigned int *length)
{
	VALUE_PAIR *session_id = fr_pair_find_by_num(packet->vps, PW_ACCT_SESSION_ID, 0, TAG_ANY);

	if (session_id) {
		*addr = session_id->vp_strvalue;
		*length = strlen(session_id->vp_strvalue) + 1;
	} else {
		*length = 0;
	}

	return *length < 0x100 ? 0 : 1;
}

static int extract_station_id(RADIUS_PACKET *packet, const char **addr, unsigned int *length)
{
	VALUE_PAIR *station_id = fr_pair_find_by_num(packet->vps, PW_CALLING_STATION_ID, 0, TAG_ANY);

	if (station_id) {
		*addr = station_id->vp_strvalue;
		*length = strlen(station_id->vp_strvalue) + 1;
	} else {
		*length = 0;
	}

	return *length < 0x100 ? 0 : 1;
}

static int parse_tlv_set(unsigned char *buf, unsigned int buf_len, int *result)
{
    unsigned char *tlv_data = buf;
    unsigned int tlv_len = buf_len;
    unsigned char type;
    unsigned char length;
    unsigned char *value;

    bool type_read = false;
    bool result_read = false;

    int rc = 0;
    while (tlv_len > TLV_HDR_LEN && !rc)
    {
        rc = get_tlv(&tlv_data, &tlv_len, &type, &length, &value);
        if (rc != 0) {
			ERROR("TLV message buffer over/underflow");
            return 1;
        }

        switch (type) {
            case PT_TYPE_CODE:
                type_read = true;
                break;

            case PT_TYPE_RESULT:
                *result = *(int *)value;
                result_read = true;
                break;

            default:
                break;
        }
    }

    if (tlv_len != 0) {
		ERROR("Corrupted or incomplete TLV message buffer");
        return 1;
    }

    if (!type_read || !result_read) {
		ERROR("Type code or result TLVs missing from received message");
        return 1;
    }

	return 0;
}

static rlm_rcode_t mod_dispatch(rlm_proxy_partner_t *instance, unsigned char *buf, unsigned int len, int *ipc_result)
{
    int rcv_len;
	char rx_buf[MAX_PROTO_BUF_SIZE];

	if (mq_send(instance->rq, (char *)buf, len < MAX_PROTO_BUF_SIZE ? len : MAX_PROTO_BUF_SIZE, 0) == -1) {
		ERROR("rlm_proxy_partner: mq_send on MSQ %s failed", instance->rq_name);
		return RLM_MODULE_FAIL;
	}

	if ((rcv_len = mq_receive(instance->rq, rx_buf, MAX_PROTO_BUF_SIZE, NULL)) == -1) {
		ERROR("rlm_proxy_partner: mq_receive on MSQ %s failed", instance->rq_name);
		return RLM_MODULE_FAIL;
	}

	if (parse_tlv_set((unsigned char *)rx_buf, rcv_len, ipc_result) != 0) {
		ERROR("rlm_proxy_partner: parse_tlv_set on MSQ %s failed", instance->rq_name);
		return RLM_MODULE_FAIL;
	}

	return *ipc_result == 0 ? RLM_MODULE_OK : RLM_MODULE_REJECT;
}

static rlm_rcode_t CC_HINT(nonnull) mod_pre_proxy_entry(void *instance, REQUEST *request)
{
	rlm_proxy_partner_t *inst = instance;
	RADIUS_PACKET *packet = request->proxy;

	if (!packet) {
		return RLM_MODULE_NOOP;
	}

	unsigned char txBuf[MAX_PROTO_BUF_SIZE];

	unsigned char *tlv_data = txBuf;
	unsigned int tlv_len = MAX_PROTO_BUF_SIZE;

	const unsigned char *data;
	unsigned int data_len;

	switch (packet->code) {
		case PW_CODE_ACCESS_REQUEST:
		case PW_CODE_ACCOUNTING_REQUEST:
			break;
		default:
			return RLM_MODULE_NOOP;
	}

	if (extract_username(request, packet, (const char **)&data, &data_len)) {
		return RLM_MODULE_FAIL;
	}

	if (data_len == 0) {
		// A dispatched indication needs a username
		return RLM_MODULE_NOOP;
	}

	if (add_tlv(&tlv_data, &tlv_len, PT_TYPE_CODE, 1, (const unsigned char *)&packet->code) ||
	    add_tlv(&tlv_data, &tlv_len, PT_TYPE_USER_NAME, data_len, data)) {
		return RLM_MODULE_FAIL;
	}

	if (extract_nas_ip_addr(request->packet, packet, &data, &data_len)) {
		return RLM_MODULE_FAIL;
	}

	if (data_len &&
		add_tlv(&tlv_data, &tlv_len, data_len == sizeof(struct in_addr) ? PT_TYPE_NAS_IPV4_ADDR : PT_TYPE_NAS_IPV6_ADDR, data_len, data)) {
		return RLM_MODULE_FAIL;
	}

	switch (packet->code) {
		case PW_CODE_ACCESS_REQUEST:
		{
			if (extract_nas_port(packet, &data, &data_len)) {
				return RLM_MODULE_FAIL;
			}

			if (data_len &&
				add_tlv(&tlv_data, &tlv_len, PT_TYPE_NAS_PORT, data_len, data)) {
				return RLM_MODULE_FAIL;
			}
			break;
		}
		case PW_CODE_ACCOUNTING_REQUEST:
		{
			if (extract_acct_session(packet, (const char **)&data, &data_len)) {
				return RLM_MODULE_FAIL;
			}

			if (data_len &&
				add_tlv(&tlv_data, &tlv_len, PT_TYPE_ACCT_SESSION_ID, data_len, data)) {
				return RLM_MODULE_FAIL;
			}

			if (extract_station_id(packet, (const char **)&data, &data_len)) {
				return RLM_MODULE_FAIL;
			}

			if (data_len &&
				add_tlv(&tlv_data, &tlv_len, PT_TYPE_STATION_ID, data_len, data)) {
				return RLM_MODULE_FAIL;
			}
			break;
		}
		default:
			break;
	}

	int ipc_result;
	return mod_dispatch(inst, txBuf, MAX_PROTO_BUF_SIZE - tlv_len, &ipc_result);
}

static rlm_rcode_t CC_HINT(nonnull) mod_post_proxy_entry(void *instance, REQUEST *request)
{
	rlm_proxy_partner_t *inst = instance;
	RADIUS_PACKET *packet = request->proxy_reply;

	if (!packet) {
		return RLM_MODULE_NOOP;
	}

	unsigned char txBuf[MAX_PROTO_BUF_SIZE];

	unsigned char *tlv_data = txBuf;
	unsigned int tlv_len = MAX_PROTO_BUF_SIZE;

	const unsigned char *data;
	unsigned int data_len;

	switch (packet->code) {
		case PW_CODE_ACCOUNTING_RESPONSE:
			break;
		default:
			return RLM_MODULE_NOOP;
	}

	if (extract_username(request, packet, (const char **)&data, &data_len)) {
		return RLM_MODULE_FAIL;
	}

	if (data_len == 0) {
		// A dispatched indication needs a username
		return RLM_MODULE_NOOP;
	}

	if (add_tlv(&tlv_data, &tlv_len, PT_TYPE_CODE, 1, (const unsigned char *)&packet->code) ||
		add_tlv(&tlv_data, &tlv_len, PT_TYPE_USER_NAME, data_len, data)) {
		return RLM_MODULE_FAIL;
	}

	int ipc_result;
	return mod_dispatch(inst, txBuf, MAX_PROTO_BUF_SIZE - tlv_len, &ipc_result);
}

static rlm_rcode_t CC_HINT(nonnull) mod_post_auth_entry(void *instance, REQUEST *request)
{
	rlm_proxy_partner_t *inst = instance;
	RADIUS_PACKET *packet = request->proxy_reply;

	if (!packet) {
		return RLM_MODULE_NOOP;
	}

	unsigned char txBuf[MAX_PROTO_BUF_SIZE];

	unsigned char *tlv_data = txBuf;
	unsigned int tlv_len = MAX_PROTO_BUF_SIZE;

	const unsigned char *data;
	unsigned int data_len;

	switch (packet->code) {
		case PW_CODE_ACCESS_ACCEPT:
		case PW_CODE_ACCESS_REJECT:
			break;
		default:
			return RLM_MODULE_NOOP;
	}

	if (extract_username(request, packet, (const char **)&data, &data_len)) {
		return RLM_MODULE_FAIL;
	}

	if (data_len == 0) {
		// A dispatched indication needs a username
		return RLM_MODULE_NOOP;
	}

	if (add_tlv(&tlv_data, &tlv_len, PT_TYPE_CODE, 1, (const unsigned char *)&packet->code) ||
		add_tlv(&tlv_data, &tlv_len, PT_TYPE_USER_NAME, data_len, data)) {
		return RLM_MODULE_FAIL;
	}

	int ipc_result;
	return mod_dispatch(inst, txBuf, MAX_PROTO_BUF_SIZE - tlv_len, &ipc_result);
}

static rlm_rcode_t CC_HINT(nonnull) mod_recv_coa_entry(void *instance, REQUEST *request)
{
	rlm_proxy_partner_t *inst = instance;
	RADIUS_PACKET *packet = request->packet;

	if (!packet || !inst->issue_disconnects) {
		return RLM_MODULE_NOOP;
	}

	unsigned char txBuf[MAX_PROTO_BUF_SIZE];

	unsigned char *tlv_data = txBuf;
	unsigned int tlv_len = MAX_PROTO_BUF_SIZE;

	const unsigned char *data;
	unsigned int data_len;

	switch (packet->code) {
		case PW_CODE_DISCONNECT_REQUEST:
			break;
		default:
			return RLM_MODULE_NOOP;
	}

	if (extract_username(request, packet, (const char **)&data, &data_len)) {
		return RLM_MODULE_FAIL;
	}

	if (data_len == 0) {
		// A dispatched indication needs a username
		return RLM_MODULE_NOOP;
	}

	if (add_tlv(&tlv_data, &tlv_len, PT_TYPE_CODE, 1, (const unsigned char *)&packet->code) ||
		add_tlv(&tlv_data, &tlv_len, PT_TYPE_USER_NAME, data_len, data)) {
		return RLM_MODULE_FAIL;
	}

	int ipc_result;
	return mod_dispatch(inst, txBuf, MAX_PROTO_BUF_SIZE - tlv_len, &ipc_result);
}

static rlm_rcode_t CC_HINT(nonnull) mod_send_coa_entry(void *instance, REQUEST *request)
{
	rlm_proxy_partner_t *inst = instance;
	RADIUS_PACKET *packet = request->reply;

	if (!packet || !inst->issue_disconnects) {
		return RLM_MODULE_NOOP;
	}

	unsigned char txBuf[MAX_PROTO_BUF_SIZE];
	unsigned char *tlv_data = txBuf;
	unsigned int tlv_len = MAX_PROTO_BUF_SIZE;

	const unsigned char *data;
	unsigned int data_len;

	switch (packet->code) {
		case PW_CODE_DISCONNECT_ACK:
		case PW_CODE_DISCONNECT_NAK:
			break;
		default:
			return RLM_MODULE_NOOP;
	}

	if (extract_username(request, packet, (const char **)&data, &data_len)) {
		return RLM_MODULE_FAIL;
	}

	if (data_len == 0) {
		// A dispatched indication needs a username
		return RLM_MODULE_NOOP;
	}

	if (add_tlv(&tlv_data, &tlv_len, PT_TYPE_CODE, 1, (const unsigned char *)&packet->code) ||
		add_tlv(&tlv_data, &tlv_len, PT_TYPE_USER_NAME, data_len, data)) {
		return RLM_MODULE_FAIL;
	}

	int ipc_result;
	return mod_dispatch(inst, txBuf, MAX_PROTO_BUF_SIZE - tlv_len, &ipc_result);
}


extern module_t rlm_proxy_partner;
module_t rlm_proxy_partner = {
	.magic		= RLM_MODULE_INIT,
	.name		= "proxy_partner",
	.type		= RLM_TYPE_THREAD_UNSAFE,
	.inst_size	= sizeof(rlm_proxy_partner_t),
	.config		= module_config,
	.bootstrap	= mod_bootstrap,
	.instantiate	= mod_instantiate,
	.methods = {
		[MOD_PRE_PROXY]		= mod_pre_proxy_entry,
		[MOD_POST_PROXY]	= mod_post_proxy_entry,
		[MOD_POST_AUTH]		= mod_post_auth_entry,
#ifdef WITH_COA
		[MOD_RECV_COA]		= mod_recv_coa_entry,
		[MOD_SEND_COA]		= mod_send_coa_entry
#endif
	},
};
