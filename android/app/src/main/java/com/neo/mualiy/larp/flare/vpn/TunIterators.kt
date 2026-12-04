package com.neo.mualiy.larp.flare.vpn

private const val MAX_TUN_ADDRESSES = 32
private const val MAX_TUN_ROUTES = 8192
private const val MAX_TUN_DNS_SERVERS = 32

internal const val TUN_MAX_ADDRESSES: Int = MAX_TUN_ADDRESSES
internal const val TUN_MAX_ROUTES: Int = MAX_TUN_ROUTES
internal const val TUN_MAX_DNS_SERVERS: Int = MAX_TUN_DNS_SERVERS

/**
 * libbox iterator'larini sinirla. Ozellikle TunOptions getter'lari her cagride
 * yeni bir iterator dondurdugu icin dongude tekrar tekrar okunmamalidir.
 */
internal fun <T> drainTunItems(
    maxItems: Int,
    label: String,
    hasNext: () -> Boolean,
    next: () -> T,
    consume: (T) -> Unit,
): Int {
    var count = 0
    while (hasNext()) {
        if (count >= maxItems) error("TUN $label siniri asildi ($maxItems)")
        consume(next())
        count++
    }
    return count
}

internal fun <T> collectTunItems(
    maxItems: Int,
    label: String,
    hasNext: () -> Boolean,
    next: () -> T,
): List<T> = mutableListOf<T>().also { values ->
    drainTunItems(maxItems, label, hasNext, next) { values += it }
}
