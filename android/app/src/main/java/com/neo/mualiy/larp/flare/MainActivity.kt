package com.neo.mualiy.larp.flare

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.enableEdgeToEdge
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.core.content.FileProvider
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.width
import androidx.compose.ui.res.painterResource
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Share
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilledTonalButton
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearWavyProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.RadioButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.SnackbarHost
import androidx.compose.material3.SnackbarHostState
import androidx.compose.material3.Surface
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.ExperimentalMaterial3ExpressiveApi
import androidx.compose.material3.LoadingIndicator
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.neo.mualiy.larp.flare.data.ProxyEntry
import com.neo.mualiy.larp.flare.data.ProxyHealth
import com.neo.mualiy.larp.flare.data.SubParser
import com.neo.mualiy.larp.flare.data.VpnState
import com.neo.mualiy.larp.flare.data.WarpProfile
import com.neo.mualiy.larp.flare.data.normalizeCountryCode
import com.neo.mualiy.larp.flare.ui.FlareTheme
import com.neo.mualiy.larp.flare.vpn.DiagnosticLog
import kotlinx.coroutines.delay
import java.text.DateFormat
import java.util.Date
import java.util.Locale

class MainActivity : ComponentActivity() {
    private val viewModel: FlareViewModel by viewModels()

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        handleDeepLink(intent)
        setContent {
            FlareTheme {
                FlareApp(viewModel, ::shareText, ::copyText, ::shareDiagnostics)
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        handleDeepLink(intent)
    }

    private fun handleDeepLink(intent: Intent?) {
        if (intent?.action == Intent.ACTION_VIEW) {
            intent.data?.toString()?.let { viewModel.addSubscription(it) }
            intent.data = null
        }
    }

    private fun shareText(title: String, text: String) {
        startActivity(Intent.createChooser(Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"; putExtra(Intent.EXTRA_SUBJECT, title)
            putExtra(Intent.EXTRA_TEXT, text)
        }, title))
    }

    private fun copyText(label: String, text: String) {
        getSystemService(ClipboardManager::class.java)
            .setPrimaryClip(ClipData.newPlainText(label, text))
        Toast.makeText(this, "$label panoya kopyalandı", Toast.LENGTH_SHORT).show()
    }

    private fun shareDiagnostics() {
        val file = DiagnosticLog.export(this)
        val uri = FileProvider.getUriForFile(this, "$packageName.diagnostics", file)
        val send = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "CloudX Flare tanılama kaydı")
            putExtra(Intent.EXTRA_STREAM, uri)
            clipData = ClipData.newRawUri("CloudX Flare tanılama kaydı", uri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        startActivity(Intent.createChooser(send, "Tanılama kaydını paylaş"))
    }
}

private enum class Tab(val label: String) {
    HOME("Bağlantı"), PROXIES("Proxy'ler"), SUBS("Abonelikler"), PROFILES("WARP")
}

@OptIn(ExperimentalMaterial3Api::class, ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun FlareApp(
    vm: FlareViewModel,
    onShare: (String, String) -> Unit,
    onCopy: (String, String) -> Unit,
    onShareDiagnostics: () -> Unit,
) {
    val ui by vm.ui.collectAsStateWithLifecycle()
    val vpn by vm.vpnStatus.collectAsStateWithLifecycle()
    var tab by rememberSaveable { mutableStateOf(Tab.HOME) }
    var pendingConnect by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val snackbar = remember { SnackbarHostState() }
    val vpnPermission = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == android.app.Activity.RESULT_OK && pendingConnect) vm.connect()
        pendingConnect = false
    }
    val notifications = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { }

    fun connect() {
        if (Build.VERSION.SDK_INT >= 33 &&
            context.checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            PackageManager.PERMISSION_GRANTED) {
            notifications.launch(android.Manifest.permission.POST_NOTIFICATIONS)
        }
        val prepare = VpnService.prepare(context)
        if (prepare == null) vm.connect() else {
            pendingConnect = true; vpnPermission.launch(prepare)
        }
    }

    LaunchedEffect(ui.message) {
        if (ui.message.isNotBlank()) { snackbar.showSnackbar(ui.message); vm.consumeMessage() }
    }
    LaunchedEffect(vpn.state) {
        if (vpn.state == VpnState.CONNECTED) {
            while (true) { vm.tick(); delay(1000) }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(title = {
                Column {
                    Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        Image(painterResource(R.drawable.ic_flare_foreground), contentDescription = null, modifier = Modifier.size(26.dp))
                        Text("CloudX Flare", fontWeight = FontWeight.Bold)
                    }
                    Text("Larpflare", style = MaterialTheme.typography.labelMedium)
                }
            })
        },
        bottomBar = {
            NavigationBar {
                Tab.entries.forEach { item ->
                    NavigationBarItem(selected = tab == item, onClick = { tab = item },
                        icon = {
                            when (item) {
                                Tab.HOME -> Icon(Icons.Default.Check, null)
                                Tab.PROXIES -> Icon(Icons.Default.Search, null)
                                Tab.SUBS -> Icon(Icons.Default.Refresh, null)
                                Tab.PROFILES -> Icon(Icons.Default.Share, null)
                            }
                        }, label = { Text(item.label) })
                }
            }
        },
        snackbarHost = { SnackbarHost(snackbar) },
    ) { padding ->
        Box(Modifier.padding(padding)) {
            when (tab) {
                Tab.HOME -> HomeScreen(ui, vpn, onConnect = ::connect,
                    onDisconnect = vm::disconnect, onRetest = vm::retest,
                    onShareDiagnostics = onShareDiagnostics, onSpeedTest = vm::runSpeedTest, onNavigate = { tab = it })
                Tab.PROXIES -> ProxiesScreen(ui, vm::selectProxy, vm::toggleFavorite, vm::refreshSubscriptions,
                    vm::testProxies, vm::testUdpRoute, onNavigate = { tab = it })
                Tab.SUBS -> SubscriptionsScreen(ui, vm::addSubscription,
                    vm::removeSubscription, vm::refreshSubscriptions)
                Tab.PROFILES -> ProfilesScreen(ui, vm::registerWarp, vm::importProfile,
                    vm::deleteProfile, vm::exportWg, vm::exportSingBox, onShare, onCopy)
            }
        }
    }
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun HomeScreen(
    ui: FlareUiState,
    vpn: com.neo.mualiy.larp.flare.data.VpnStatus,
    onConnect: () -> Unit,
    onDisconnect: () -> Unit,
    onRetest: () -> Unit,
    onShareDiagnostics: () -> Unit,
    onSpeedTest: () -> Unit,
    onNavigate: (Tab) -> Unit,
) {
    val profile = ui.profiles.lastOrNull()
    val active = vpn.state == VpnState.CONNECTED || vpn.state == VpnState.CONNECTING
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState())
        .padding(20.dp), verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Card(shape = RoundedCornerShape(32.dp), colors = CardDefaults.cardColors(
            containerColor = when (vpn.state) {
                VpnState.CONNECTED -> MaterialTheme.colorScheme.secondaryContainer
                VpnState.ERROR -> MaterialTheme.colorScheme.errorContainer
                else -> MaterialTheme.colorScheme.primaryContainer
            }), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(24.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    if (ui.busy || vpn.state == VpnState.CONNECTING)
                        LoadingIndicator(Modifier.size(40.dp))
                    else Box(Modifier.size(16.dp), contentAlignment = Alignment.Center) {
                        Surface(Modifier.size(16.dp), shape = RoundedCornerShape(8.dp),
                            color = if (vpn.state == VpnState.CONNECTED)
                                MaterialTheme.colorScheme.secondary else MaterialTheme.colorScheme.outline) {}
                    }
                    Column {
                        Text(when (vpn.state) {
                            VpnState.CONNECTED -> "Bağlı"
                            VpnState.CONNECTING -> "Bağlanıyor"
                            VpnState.DISCONNECTING -> "Kapatılıyor"
                            VpnState.ERROR -> "Bağlantı hatası"
                            else -> "Bağlantı kapalı"
                        }, style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
                        Text(vpn.message.ifBlank { "WARP tüneli kapalı" },
                            style = MaterialTheme.typography.bodyMedium)
                    }
                }
                if (vpn.state == VpnState.CONNECTED)
                    Text("Süre: ${vpn.elapsedSeconds / 60}:${(vpn.elapsedSeconds % 60).toString().padStart(2, '0')}")
                Text("WARP → ${ui.selectedProxy?.scheme?.uppercase() ?: "doğrudan"} → İnternet",
                    style = MaterialTheme.typography.titleMedium)
                Button(onClick = if (active) onDisconnect else onConnect,
                    enabled = profile != null && !ui.busy && !ui.loadingProxies &&
                        vpn.state != VpnState.DISCONNECTING,
                    modifier = Modifier.fillMaxWidth().height(56.dp),
                    shape = RoundedCornerShape(24.dp)) {
                    Text(if (active) "VPN'yi durdur" else "VPN'yi başlat")
                }
                if (vpn.state == VpnState.CONNECTED) {
                    FilledTonalButton(onClick = onSpeedTest, enabled = !ui.speedTestBusy,
                        modifier = Modifier.fillMaxWidth()) {
                        Text(if (ui.speedTestBusy) "Hız testi çalışıyor…" else "Hız testi")
                    }
                    if (ui.speedTestResult.isNotBlank()) Text(ui.speedTestResult,
                        style = MaterialTheme.typography.bodySmall)
                }
                if (profile == null) Text("Başlamak için WARP sekmesinden hesapsız profil oluştur.",
                    style = MaterialTheme.typography.bodySmall)
            }
        }

        val diagnostics = vpn.diagnostics
        if (diagnostics.checks.isNotEmpty() || diagnostics.failureCode.isNotBlank()) {
            SectionTitle("Bağlantı doğrulaması")
            Card(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    if (diagnostics.physicalIp.isNotBlank())
                        Text("Fiziksel IP: ${diagnostics.physicalIp}", style = MaterialTheme.typography.bodyMedium)
                    if (diagnostics.exitIp.isNotBlank())
                        Text("Çıkış IP: ${diagnostics.exitIp}",
                            style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                    diagnostics.checks.forEach { step ->
                        val label = when (step.name) {
                            "physical-ip" -> "Fiziksel IP"
                            "physical-url" -> "Fiziksel HTTPS"
                            "ip" -> "VPN IP"
                            "http" -> "HTTPS/204"
                            "udp" -> "UDP/STUN"
                            else -> step.name
                        }
                        Text("${if (step.ok) "✓" else "•"} $label: " +
                            step.value.ifBlank { step.code },
                            style = MaterialTheme.typography.bodyMedium,
                            color = if (step.ok) MaterialTheme.colorScheme.secondary
                            else MaterialTheme.colorScheme.error)
                        if (!step.ok && step.detail.isNotBlank())
                            Text("${step.code} · ${step.detail}",
                                style = MaterialTheme.typography.labelMedium,
                                color = MaterialTheme.colorScheme.error)
                    }
                    if (diagnostics.failureCode.isNotBlank()) {
                        Text(diagnostics.failureCode, fontWeight = FontWeight.Bold,
                            color = MaterialTheme.colorScheme.error)
                        if (diagnostics.failureDetail.isNotBlank())
                            Text(diagnostics.failureDetail, style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.error)
                    }
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = onRetest,
                            enabled = vpn.state == VpnState.CONNECTED,
                            modifier = Modifier.weight(1f)) { Text("UDP/STUN testi") }
                        OutlinedButton(onClick = onShareDiagnostics,
                            modifier = Modifier.weight(1f)) { Text("Kaydı paylaş") }
                    }
                    Text("Kayıt; hata kodlarını, denenen uç noktaları ve libbox/WARP olaylarını içerir.",
                        style = MaterialTheme.typography.labelSmall)
                }
            }
        } else {
            OutlinedButton(onClick = onShareDiagnostics, modifier = Modifier.fillMaxWidth()) {
                Text("Tanılama kaydını paylaş")
            }
        }

        SectionTitle("Çıkış rotan")
        Card(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(ui.selectedProxy?.name?.ifBlank { ui.selectedProxy.host }
                    ?: "Doğrudan Cloudflare WARP", style = MaterialTheme.typography.titleLarge)
                Text(ui.selectedProxy?.let {
                    "${it.host}:${it.port} · ${it.scheme.uppercase()} · ${countryName(it.country)}"
                } ?: "Ülke seçmek için ücretsiz bir abonelik proxy'si ekle.",
                    style = MaterialTheme.typography.bodyMedium)
                FilledTonalButton(onClick = { onNavigate(Tab.PROXIES) },
                    modifier = Modifier.fillMaxWidth()) { Text("Ülke / proxy seç") }
            }
        }

        SectionTitle("WARP profilin")
        Card(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text(profile?.name ?: "Henüz profil yok", style = MaterialTheme.typography.titleLarge)
                Text(profile?.let { "${it.endpoint()} · ${it.addressV4}" }
                    ?: "Hesap, kart veya API token gerektirmez.",
                    style = MaterialTheme.typography.bodyMedium)
                TextButton(onClick = { onNavigate(Tab.PROFILES) }) { Text("Profili yönet") }
            }
        }
        Text("CloudX-WarpNEO · sing-box 1.14.7 · API 37 hedefi",
            style = MaterialTheme.typography.labelSmall, modifier = Modifier.padding(4.dp))
    }
}

@Composable
private fun SectionTitle(text: String) {
    Text(text, style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold,
        modifier = Modifier.padding(top = 8.dp))
}

@OptIn(ExperimentalMaterial3ExpressiveApi::class)
@Composable
private fun ProxiesScreen(
    ui: FlareUiState,
    onSelect: (ProxyEntry?) -> Unit,
    onFavorite: (ProxyEntry) -> Unit,
    onRefresh: () -> Unit,
    onTest: () -> Unit,
    onUdpTest: () -> Unit,
    onNavigate: (Tab) -> Unit,
) {
    var query by rememberSaveable { mutableStateOf("") }
    var country by rememberSaveable { mutableStateOf("") }
    var udpOnly by rememberSaveable { mutableStateOf(true) }
    var hideUnhealthy by rememberSaveable { mutableStateOf(true) }
    var healthFilter by rememberSaveable { mutableStateOf("all") }
    var protocol by rememberSaveable { mutableStateOf("all") }
    var category by rememberSaveable { mutableStateOf("all") }
    var filtersExpanded by rememberSaveable { mutableStateOf(false) }
    val countries = remember(ui.proxies) {
        ui.proxies.map { normalizeCountryCode(it.country).ifBlank { "?" } }.distinct().sorted()
    }
    val filtered = ui.proxies.filter {
        (country.isBlank() || normalizeCountryCode(it.country).ifBlank { "?" } == country) &&
        (protocol == "all" || it.scheme.equals(protocol, true) ||
            (protocol == "hysteria2" && it.scheme.equals("hy2", true))) &&
        (category != "favorites" || it.stableId in ui.favoriteProxyIds) &&
        (!udpOnly || it.udpCapable) &&
        (!hideUnhealthy || it.health != ProxyHealth.UNHEALTHY) &&
        (healthFilter == "all" ||
            (healthFilter == "healthy" && it.health == ProxyHealth.HEALTHY) ||
            (healthFilter == "unhealthy" && it.health == ProxyHealth.UNHEALTHY) ||
            (healthFilter == "unknown" && (it.health == ProxyHealth.UNKNOWN ||
                it.health == ProxyHealth.CHECKING))) &&
        (query.isBlank() || "${it.name} ${it.host} ${countryName(it.country)}".contains(query, true))
    }.sortedWith(compareBy<ProxyEntry> { it.sortRank }
        .thenBy { if (it.latencyMs > 0) it.latencyMs else Double.MAX_VALUE }
        .thenBy { normalizeCountryCode(it.country).ifBlank { "ZZ" } }
        .thenBy { it.name.lowercase(Locale.ROOT) })
    Column(Modifier.fillMaxSize().padding(horizontal = 16.dp)) {
        OutlinedTextField(value = query, onValueChange = { query = it },
            modifier = Modifier.fillMaxWidth().padding(vertical = 12.dp),
            leadingIcon = { Icon(Icons.Default.Search, null) }, singleLine = true,
            label = { Text("Proxy, sunucu veya ülke ara") })
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(vertical = 4.dp)) {
                item { FilterChip(selected = category == "all", onClick = { category = "all" }, label = { Text("Tümü") }) }
                item { FilterChip(selected = category == "favorites", onClick = { category = if (category == "favorites") "all" else "favorites" }, label = { Text("★ Favoriler ${ui.favoriteProxyIds.size}") }) }
            }
        TextButton(onClick = { filtersExpanded = !filtersExpanded }) {
            Text(if (filtersExpanded) "Filtreleri gizle" else "Ülke, protokol ve durum filtreleri ▾")
        }
        if (filtersExpanded) {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Yalnızca UDP-capable", Modifier.weight(1f), style = MaterialTheme.typography.bodyMedium)
                Switch(checked = udpOnly, onCheckedChange = { udpOnly = it })
            }
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp), contentPadding = PaddingValues(vertical = 4.dp)) {
                item { FilterChip(selected = protocol == "all", onClick = { protocol = "all" }, label = { Text("Tüm protokoller") }) }
                items((ui.proxies.map { if (it.scheme.equals("hy2", true)) "hysteria2" else it.scheme.lowercase() } + listOf("hysteria2", "ss", "trojan", "vless", "vmess"))
                    .distinct().sorted()) { scheme ->
                    val count = ui.proxies.count { it.scheme.equals(scheme, true) ||
                        (scheme == "hysteria2" && it.scheme.equals("hy2", true)) }
                    FilterChip(selected = protocol == scheme, onClick = { protocol = if (protocol == scheme) "all" else scheme },
                        label = { Text("${scheme.uppercase()} · $count") })
                }
            }
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(vertical = 8.dp)) {
                item { FilterChip(selected = country.isBlank(), onClick = { country = "" },
                    label = { Text("Tümü") }) }
                items(countries) { code -> FilterChip(selected = country == code,
                    onClick = { country = if (country == code) "" else code },
                    label = { Text("${flag(code)} ${if (code == "?") "Bilinmiyor" else countryName(code)}") }) }
            }
            LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp),
                contentPadding = PaddingValues(vertical = 4.dp)) {
                item { FilterChip(selected = healthFilter == "all", onClick = { healthFilter = "all" },
                    label = { Text("Tüm durumlar") }) }
                item { FilterChip(selected = healthFilter == "healthy", onClick = { healthFilter = "healthy" },
                    label = { Text("Sağlıklı ${ui.proxies.count { it.health == ProxyHealth.HEALTHY }}") }) }
                item { FilterChip(selected = healthFilter == "unhealthy", onClick = {
                    healthFilter = "unhealthy"; hideUnhealthy = false
                },
                    label = { Text("Bağlanamayan ${ui.proxies.count { it.health == ProxyHealth.UNHEALTHY }}") }) }
                item { FilterChip(selected = healthFilter == "unknown", onClick = { healthFilter = "unknown" },
                    label = { Text("Test edilmemiş") }) }
            }
            Row(verticalAlignment = Alignment.CenterVertically) {
                Text("Bağlanamayanları gizle", Modifier.weight(1f),
                    style = MaterialTheme.typography.bodyMedium)
                Switch(checked = hideUnhealthy, onCheckedChange = { hideUnhealthy = it })
            }
        }
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp),
            modifier = Modifier.padding(vertical = 8.dp)) {
            FilledTonalButton(onClick = onRefresh, enabled = !ui.loadingProxies,
                modifier = Modifier.weight(1f)) { Text("Yenile") }
            OutlinedButton(onClick = onTest, enabled = ui.proxies.isNotEmpty() && !ui.loadingProxies,
                modifier = Modifier.weight(1f)) { Text("TCP testi") }
            OutlinedButton(onClick = onUdpTest, enabled = true,
                modifier = Modifier.weight(1f)) { Text("UDP") }
        }
        Text("Port testi TCP düğümlerinde TCP, QUIC (Hysteria2/TUIC) düğümlerinde UDP portunu yoklar; UDP düğmesi yalnızca bağlı VPN rotasındaki STUN trafiğini doğrular.",
            style = MaterialTheme.typography.labelSmall, color = MaterialTheme.colorScheme.onSurfaceVariant)
        if (ui.loadingProxies) {
            LinearWavyProgressIndicator(Modifier.fillMaxWidth())
            if (ui.progress.isNotBlank()) Text(ui.progress,
                style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(top = 6.dp))
        }
        if (ui.proxies.isEmpty()) {
            Card(Modifier.fillMaxWidth(), shape = RoundedCornerShape(24.dp)) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                    Text("Henüz proxy yok", style = MaterialTheme.typography.titleLarge)
                    Text("Ücretsiz GitHub aboneliklerini ekle; ülkeler proxy adlarından veya IP coğrafyasından çözülür.")
                    Button(onClick = { onNavigate(Tab.SUBS) }) { Text("Abonelik ekle") }
                }
            }
        } else {
            Text("${filtered.size} proxy · ${ui.proxies.count { it.health == ProxyHealth.HEALTHY }} TCP açık · " +
                "${ui.proxies.count { it.health == ProxyHealth.UNHEALTHY }} kapalı · " +
                "${ui.proxies.count { it.health == ProxyHealth.UNKNOWN }} test edilmemiş",
                style = MaterialTheme.typography.labelMedium, modifier = Modifier.padding(vertical = 8.dp))
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp),
                contentPadding = PaddingValues(bottom = 24.dp)) {
                item {
                    Card(shape = RoundedCornerShape(20.dp)) {
                        Row(Modifier.fillMaxWidth().padding(16.dp), verticalAlignment = Alignment.CenterVertically) {
                            RadioButton(selected = ui.selectedProxy == null, onClick = { onSelect(null) })
                            Column(Modifier.weight(1f)) {
                                Text("Doğrudan WARP", fontWeight = FontWeight.SemiBold)
                                Text("Proxy detour olmadan Cloudflare çıkışı", style = MaterialTheme.typography.bodySmall)
                            }
                        }
                    }
                }
                items(filtered, key = { it.scheme + it.host + it.port + it.uuid + it.password }) { proxy ->
                    ProxyCard(proxy, selected = ui.selectedProxy?.let { selected ->
                        selected.scheme == proxy.scheme && selected.host == proxy.host &&
                            selected.port == proxy.port && selected.uuid == proxy.uuid &&
                            selected.password == proxy.password
                    } == true, favorite = proxy.stableId in ui.favoriteProxyIds,
                        onFavorite = { onFavorite(proxy) }, onClick = { onSelect(proxy) })
                }
            }
        }
    }
}

@Composable
private fun ProxyCard(proxy: ProxyEntry, selected: Boolean, favorite: Boolean, onFavorite: () -> Unit, onClick: () -> Unit) {
    Card(onClick = onClick, shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth(),
        colors = when {
            selected -> CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.secondaryContainer)
            proxy.health == ProxyHealth.UNHEALTHY -> CardDefaults.cardColors(
                containerColor = MaterialTheme.colorScheme.errorContainer)
            else -> CardDefaults.cardColors()
        }) {
        Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)) {
            RadioButton(selected = selected, onClick = onClick)
            Column(Modifier.weight(1f), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text("${flag(proxy.country)} ${proxy.name.ifBlank { proxy.host }}",
                    fontWeight = FontWeight.SemiBold, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${proxy.host}:${proxy.port} · ${if (proxy.scheme.equals("hy2", true)) "HYSTERIA2" else proxy.scheme.uppercase()} · ${countryName(proxy.country)}",
                    style = MaterialTheme.typography.bodySmall, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(buildString {
                    append(when (proxy.health) {
                        ProxyHealth.HEALTHY -> if (proxy.isQuic) "✓ UDP/QUIC açık" else "✓ TCP açık"
                        ProxyHealth.UNHEALTHY -> "✕ TCP kapalı"
                        ProxyHealth.UNSUPPORTED -> "WARP için uygun değil"
                        ProxyHealth.CHECKING -> "TCP test ediliyor…"
                        ProxyHealth.UNKNOWN -> "Test edilmemiş"
                    })
                    if (proxy.rttMs > 0) append(" · ${if (proxy.isQuic) "UDP" else "TCP"} ${proxy.rttMs.toInt()} ms")
                    if (!proxy.udpCapable) append(" · TCP-only")
                    if (proxy.geoGuessed) append(" · IP konumu")
                }, style = MaterialTheme.typography.labelSmall,
                    color = when (proxy.health) {
                        ProxyHealth.UNHEALTHY, ProxyHealth.UNSUPPORTED -> MaterialTheme.colorScheme.error
                        ProxyHealth.HEALTHY -> MaterialTheme.colorScheme.secondary
                        else -> MaterialTheme.colorScheme.onSurfaceVariant
                    })
                if (proxy.healthDetail.isNotBlank()) Text(proxy.healthDetail,
                    style = MaterialTheme.typography.labelSmall,
                    color = if (proxy.health == ProxyHealth.UNHEALTHY)
                        MaterialTheme.colorScheme.error else MaterialTheme.colorScheme.onSurfaceVariant,
                    maxLines = 1, overflow = TextOverflow.Ellipsis)
            }
            TextButton(onClick = onFavorite) { Text(if (favorite) "★" else "☆") }
        }
    }
}

@Composable
private fun SubscriptionsScreen(
    ui: FlareUiState,
    onAdd: (String, String) -> Unit,
    onRemove: (String) -> Unit,
    onRefresh: () -> Unit,
) {
    var customUrl by rememberSaveable { mutableStateOf("") }
    val existing = ui.subscriptions.map { it.url }.toSet()
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Card(shape = RoundedCornerShape(28.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.secondaryContainer)) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Ücretsiz abonelik kaynakları", style = MaterialTheme.typography.titleLarge,
                    fontWeight = FontWeight.Bold)
                Text("Hesap veya token yok. Kaynaklar GitHub üzerinden herkesin kullanımına açık; proxy'ler topluluk tarafından paylaşılır.")
                Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    Button(onClick = onRefresh, enabled = !ui.loadingProxies,
                        modifier = Modifier.weight(1f)) { Text("Tümünü yenile") }
                    if (ui.loadingProxies) CircularProgressIndicator(Modifier.size(28.dp))
                }
                if (ui.loadingProxies && ui.progress.isNotBlank())
                    Text(ui.progress, style = MaterialTheme.typography.labelMedium)
            }
        }
        SectionTitle("Önerilen kaynaklar")
        SubParser.SUB_SOURCES.forEach { (key, source) ->
            val added = source.first in existing
            Card(shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("$key · ${source.second}", fontWeight = FontWeight.SemiBold)
                    Text(source.first, style = MaterialTheme.typography.bodySmall,
                        maxLines = 2, overflow = TextOverflow.Ellipsis)
                    OutlinedButton(onClick = { if (!added) onAdd(source.first, key) },
                        enabled = !added && !ui.busy) { Text(if (added) "Eklendi ✓" else "Aboneliği ekle") }
                }
            }
        }
        SectionTitle("Kendi bağlantın")
        Card(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedTextField(value = customUrl, onValueChange = { customUrl = it },
                    modifier = Modifier.fillMaxWidth(), label = { Text("https:// veya sn:// bağlantısı") },
                    singleLine = true, keyboardOptions = KeyboardOptions(
                        keyboardType = KeyboardType.Uri, imeAction = ImeAction.Done))
                Button(onClick = { onAdd(customUrl.trim(), ""); customUrl = "" },
                    enabled = customUrl.isNotBlank() && !ui.busy,
                    modifier = Modifier.fillMaxWidth()) { Text("Abonelik ekle ve indir") }
            }
        }
        SectionTitle("Eklenen abonelikler")
        if (ui.subscriptions.isEmpty()) Text("Henüz abonelik eklenmedi.")
        ui.subscriptions.forEach { sub ->
            Card(shape = RoundedCornerShape(20.dp), modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                    Column(Modifier.weight(1f)) {
                        Text(sub.name, fontWeight = FontWeight.SemiBold)
                        Text("${sub.count} proxy" + if (sub.lastFetch > 0) " · " +
                            DateFormat.getDateTimeInstance(DateFormat.SHORT, DateFormat.SHORT)
                                .format(Date(sub.lastFetch)) else "",
                            style = MaterialTheme.typography.bodySmall)
                        if (sub.lastError.isNotBlank()) Text("İndirme hatası: ${sub.lastError}",
                            style = MaterialTheme.typography.labelSmall,
                            color = MaterialTheme.colorScheme.error)
                    }
                    TextButton(onClick = { onRemove(sub.name) }) { Text("Kaldır") }
                }
            }
        }
    }
}

@Composable
private fun ProfilesScreen(
    ui: FlareUiState,
    onRegister: () -> Unit,
    onImport: (String, String) -> Unit,
    onDelete: (String) -> Unit,
    onExportWg: (WarpProfile) -> String,
    onExportSingBox: () -> String?,
    onShare: (String, String) -> Unit,
    onCopy: (String, String) -> Unit,
) {
    var importing by remember { mutableStateOf(false) }
    var importText by rememberSaveable { mutableStateOf("") }
    var importName by rememberSaveable { mutableStateOf("") }
    var deleteId by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    Column(Modifier.fillMaxSize().verticalScroll(rememberScrollState()).padding(20.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp)) {
        Card(shape = RoundedCornerShape(28.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer)) {
            Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Text("Hesapsız WARP", style = MaterialTheme.typography.headlineSmall,
                    fontWeight = FontWeight.Bold)
                Text("Cloudflare consumer API'siyle cihazına özel WireGuard profili oluşturulur. Hesap, kart, e-posta veya token istenmez.")
                Button(onClick = onRegister, enabled = !ui.busy,
                    modifier = Modifier.fillMaxWidth().height(52.dp), shape = RoundedCornerShape(22.dp)) {
                    if (ui.busy) CircularProgressIndicator(Modifier.size(22.dp),
                        color = MaterialTheme.colorScheme.onPrimary)
                    else Text("Yeni WARP profili oluştur")
                }
            }
        }
        Card(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Text("wg-quick profili içe aktar", Modifier.weight(1f),
                        fontWeight = FontWeight.SemiBold)
                    Switch(checked = importing, onCheckedChange = { importing = it })
                }
                if (importing) {
                    OutlinedTextField(value = importName, onValueChange = { importName = it },
                        label = { Text("Profil adı") }, singleLine = true,
                        modifier = Modifier.fillMaxWidth())
                    OutlinedTextField(value = importText, onValueChange = { importText = it },
                        label = { Text("[Interface] ile başlayan yapılandırma") },
                        modifier = Modifier.fillMaxWidth().height(180.dp))
                    Button(onClick = { onImport(importText, importName.ifBlank { "İçe aktarılan WARP" });
                        importText = ""; importName = ""; importing = false },
                        enabled = importText.isNotBlank() && !ui.busy,
                        modifier = Modifier.fillMaxWidth()) { Text("İçe aktar") }
                }
            }
        }
        SectionTitle("Profillerin")
        ui.profiles.forEach { profile ->
            Card(shape = RoundedCornerShape(24.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Icon(Icons.Default.Check, null, tint = MaterialTheme.colorScheme.secondary)
                        Text(profile.name, Modifier.weight(1f).padding(start = 8.dp),
                            style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.SemiBold)
                    }
                    Text(profile.endpoint(), style = MaterialTheme.typography.bodyMedium)
                    Text("${profile.addressV4} · ${profile.addressV6}",
                        style = MaterialTheme.typography.bodySmall)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        FilledTonalButton(onClick = { onShare("${profile.name}.conf", onExportWg(profile)) }) {
                            Icon(Icons.Default.Share, null, Modifier.size(18.dp)); Text("Dışa aktar")
                        }
                        TextButton(onClick = { onCopy("WireGuard profili", onExportWg(profile)) }) { Text("Kopyala") }
                        TextButton(onClick = { deleteId = profile.id }) {
                            Icon(Icons.Default.Delete, null, Modifier.size(18.dp)); Text("Sil")
                        }
                    }
                }
            }
        }
        if (ui.profiles.isNotEmpty()) {
            OutlinedButton(onClick = {
                onExportSingBox()?.let { onShare("flare-singbox.json", it) }
                    ?: Toast.makeText(context, "Önce bir WARP profili oluştur", Toast.LENGTH_SHORT).show()
            }, modifier = Modifier.fillMaxWidth()) { Text("sing-box yapılandırmasını dışa aktar") }
        }
        Card(shape = RoundedCornerShape(24.dp),
            colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)) {
            Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                Text("İmza ve güvenlik", fontWeight = FontWeight.Bold)
                Text("Bu APK, CloudX Flare için ayrı oluşturulmuş bir release anahtarıyla imzalanır. Profil özel anahtarları yalnızca uygulamanın özel dizininde saklanır.")
                Text("SHA-256: 1D:18:12:E7:2F:63:76:A1:67:E3:D7:54:11:23:AD:3F:74:E5:7F:6E:29:77:2E:49:00:59:82:62:60:D9:36:C5",
                    style = MaterialTheme.typography.labelSmall)
            }
        }
    }
    deleteId?.let { id ->
        AlertDialog(onDismissRequest = { deleteId = null },
            title = { Text("Profil silinsin mi?") },
            text = { Text("Bu işlem geri alınamaz. Önce WireGuard profilini dışa aktarman önerilir.") },
            confirmButton = { TextButton(onClick = { onDelete(id); deleteId = null }) { Text("Sil") } },
            dismissButton = { TextButton(onClick = { deleteId = null }) { Text("Vazgeç") } })
    }
}

private fun flag(code: String): String {
    val normalized = normalizeCountryCode(code)
    if (normalized.length != 2) return "🌐"
    val base = 0x1F1E6
    return String(Character.toChars(base + (normalized[0] - 'A'))) +
        String(Character.toChars(base + (normalized[1] - 'A')))
}

private fun countryName(code: String): String {
    val normalized = normalizeCountryCode(code)
    if (normalized.isBlank()) return "Ülke bilinmiyor"
    return Locale("", normalized).getDisplayCountry(Locale("tr")).ifBlank { normalized }
}
