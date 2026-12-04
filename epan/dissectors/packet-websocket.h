/** @file
 *
 * WebSocket dissector public helpers (mid-stream conversation bootstrap).
 *
 * Wireshark - Network traffic analyzer
 * By Gerald Combs <gerald@wireshark.org>
 * Copyright 1998 Gerald Combs
 *
 * SPDX-License-Identifier: GPL-2.0-or-later
 */

#ifndef __PACKET_WEBSOCKET_H__
#define __PACKET_WEBSOCKET_H__

#include <epan/conversation.h>
#include <epan/packet.h>

#ifdef __cplusplus
extern "C" {
#endif /* __cplusplus */

/**
 * Seed WebSocket conversation state without an HTTP Upgrade in-capture
 * (for example from a TLS session checkpoint).
 *
 * @param conv          TCP conversation carrying WebSocket
 * @param server_port   WebSocket server port (from checkpoint flow.server_port)
 * @param subprotocol   Sec-WebSocket-Protocol value, or NULL
 * @param extensions    Sec-WebSocket-Extensions response value, or NULL
 */
void websocket_conversation_bootstrap(conversation_t *conv, uint16_t server_port,
                                      const char *subprotocol,
                                      const char *extensions);

/**
 * Dissector handle registered as "websocket" (TLS app-data / http.upgrade).
 */
dissector_handle_t websocket_get_handle(void);

#ifdef __cplusplus
}
#endif /* __cplusplus */

#endif /* __PACKET_WEBSOCKET_H__ */
