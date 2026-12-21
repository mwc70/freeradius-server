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
 * @file proxy_partner_data.h
 * @brief Proxy partner data functions.
 *
 * @copyright 2000, 2026 The FreeRADIUS server project
 */
#ifndef PROXY_PROTOCOL_H
#define PROXY_PROTOCOL_H

#define MAX_PROTO_BUF_SIZE 256

#define TLV_HDR_LEN 2

typedef struct address_set
{
    unsigned int nas_port;
    unsigned char *ip_addr;
    unsigned int ip_addr_len;
    char *acct_session_id;
    char *station_id;
} address_set;

typedef enum partner_tlv_type {
	PT_TYPE_CODE = 0,
	PT_TYPE_USER_NAME,
	PT_TYPE_NAS_IPV4_ADDR,
	PT_TYPE_NAS_IPV6_ADDR,
	PT_TYPE_NAS_PORT,
	PT_TYPE_ACCT_SESSION_ID,
	PT_TYPE_STATION_ID,
	PT_TYPE_RESULT,
	PT_TYPE_MAX
} partner_tlv_type;

int add_tlv(unsigned char **buf_start, unsigned int *buf_len, unsigned char type, unsigned char length, const unsigned char *value);
int get_tlv(unsigned char **buf_start, unsigned int *buf_len, unsigned char *type, unsigned char *length, unsigned char **value);

#endif
