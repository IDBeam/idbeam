// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Touhid Shaikh

package com.touhidshaikh.idbeam.core

/** Messages between phone and watch, sent over the Wearable Data Layer. */
object WatchPaths {
    // phone to watch
    const val REQUEST = "/idbeam/request" // payload to approve
    const val CANCEL = "/idbeam/cancel" // request id
    const val STATE = "/idbeam/state" // {pcs: [{host, name, connected, enrolled, power, desktop, locked}]}
    const val ALERT = "/idbeam/alert" // text
    const val RESULT = "/idbeam/result" // {ok, text}

    // watch to phone
    const val HELLO = "/idbeam/hello" // asks for STATE
    const val OFFER_KEY = "/idbeam/offer" // {key, name}
    const val RESPOND = "/idbeam/respond" // {id, decision, sig}
    const val ACTION = "/idbeam/action" // {host, kind}
}
