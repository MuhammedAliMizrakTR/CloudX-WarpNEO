package com.neo.mualiy.larp.flare.vpn

internal data class TunPrefix(val address: String, val prefix: Int)

internal data class TunRoutePlan(
    val inet4: List<TunPrefix>,
    val inet6: List<TunPrefix>,
    val inet4Excludes: List<TunPrefix>,
    val inet6Excludes: List<TunPrefix>,
    val useExcludeRouteApi: Boolean,
)

/**
 * Android 13+ API'sinde routeAddress ve excludeRoute birlikte kullanılmalı.
 * routeRange eski API'ler içindir; yeni API'de kullanmak boş/eksik rota
 * listesine ve TUN dışına sızan trafiğe yol açabilir.
 */
internal fun planTunRoutes(
    sdkInt: Int,
    hasInet4Address: Boolean,
    hasInet6Address: Boolean,
    routeAddress4: List<TunPrefix>,
    routeAddress6: List<TunPrefix>,
    routeRange4: List<TunPrefix>,
    routeRange6: List<TunPrefix>,
    routeExcludeAddress4: List<TunPrefix>,
    routeExcludeAddress6: List<TunPrefix>,
): TunRoutePlan {
    val useExcludeRouteApi = sdkInt >= 33
    val inet4 = if (useExcludeRouteApi) routeAddress4 else routeRange4
    val inet6 = if (useExcludeRouteApi) routeAddress6 else routeRange6
    return TunRoutePlan(
        inet4 = inet4.ifEmpty {
            if (hasInet4Address) listOf(TunPrefix("0.0.0.0", 0)) else emptyList()
        },
        inet6 = inet6.ifEmpty {
            if (hasInet6Address) listOf(TunPrefix("::", 0)) else emptyList()
        },
        inet4Excludes = if (useExcludeRouteApi) routeExcludeAddress4 else emptyList(),
        inet6Excludes = if (useExcludeRouteApi) routeExcludeAddress6 else emptyList(),
        useExcludeRouteApi = useExcludeRouteApi,
    )
}
