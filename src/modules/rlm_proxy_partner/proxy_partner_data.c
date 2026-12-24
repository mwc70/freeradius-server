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
 * @file proxy_partner_data.c
 * @brief Proxy partner data functions.
 *
 * @copyright 2000, 2026 The FreeRADIUS server project
 */
RCSID("$Id$")

#include "proxy_partner_data.h"

int add_tlv(unsigned char **buf_start, unsigned int *buf_len, unsigned char type, unsigned char length, const unsigned char *value)
{
	if (*buf_len < TLV_HDR_LEN + (unsigned int)length || *buf_len > MAX_PROTO_BUF_SIZE) {
		return 1;
	}

	unsigned char *p = *buf_start;
	*p++ = type;
	*p++ = length;

	for (int i = 0; i < length; i++) {
		*p++ = *value++;
	}

	*buf_start = p;
	*buf_len -= TLV_HDR_LEN + length;

	return 0;
}

int get_tlv(unsigned char **buf_start, unsigned int *buf_len, unsigned char *type, unsigned char *length, unsigned char **value)
{
	if (*buf_len < TLV_HDR_LEN || *buf_len > MAX_PROTO_BUF_SIZE) {
		return 1;
	}

	unsigned char *p = *buf_start;
	*type = *p++;
	*length = *p++;

	if (*buf_len < TLV_HDR_LEN + (unsigned int)*length) {
		return 1;
	}

	*value = p;

	*buf_start += TLV_HDR_LEN + *length;
	*buf_len -= TLV_HDR_LEN + *length;

	return 0;
}
