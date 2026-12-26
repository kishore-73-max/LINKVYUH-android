package com.linkvyuh.app.ui.screens

import android.content.ClipData
import android.content.ClipboardManager
import android.content.Context
import android.net.Uri
import android.widget.Toast
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.linkvyuh.app.config.BackendConfig
import com.linkvyuh.app.domain.LinkValidator
import com.linkvyuh.app.domain.PendingOverrideConfirmation
import com.linkvyuh.app.model.LinkInspectionState
import com.linkvyuh.app.model.ScanUiState
import com.linkvyuh.app.network.models.CoverageReport
import com.linkvyuh.app.network.models.DecisionFactor
import com.linkvyuh.app.network.models.DeepInspectionSummary
import com.linkvyuh.app.network.models.DetectedSignal
import com.linkvyuh.app.network.models.ReputationInfo
import com.linkvyuh.app.network.models.RiskClassification
import com.linkvyuh.app.network.models.ScanResponse
import com.linkvyuh.app.network.models.ThreatIntelSummary
import com.linkvyuh.app.ui.theme.BlueAction
import com.linkvyuh.app.ui.theme.CyanAccent
import com.linkvyuh.app.ui.theme.CyanGlow
import com.linkvyuh.app.ui.theme.DangerBg
import com.linkvyuh.app.ui.theme.DangerBorder
import com.linkvyuh.app.ui.theme.DangerBorderActive
import com.linkvyuh.app.ui.theme.DangerGlow
import com.linkvyuh.app.ui.theme.DangerRed
import com.linkvyuh.app.ui.theme.NavyBackground
import com.linkvyuh.app.ui.theme.NavyBorder
import com.linkvyuh.app.ui.theme.NavyBorderActive
import com.linkvyuh.app.ui.theme.NavySurface
import com.linkvyuh.app.ui.theme.NavySurfaceElevated
import com.linkvyuh.app.ui.theme.StatusPendingBg
import com.linkvyuh.app.ui.theme.StatusPendingBorder
import com.linkvyuh.app.ui.theme.StatusPendingYellow
import com.linkvyuh.app.ui.theme.StatusSuccessBg
import com.linkvyuh.app.ui.theme.StatusSuccessBorder
import com.linkvyuh.app.ui.theme.StatusSuccessCyan
import com.linkvyuh.app.ui.theme.TextMuted
import com.linkvyuh.app.ui.theme.TextPrimary
import com.linkvyuh.app.ui.theme.TextSecondary
import com.linkvyuh.app.ui.theme.WarningBg
import com.linkvyuh.app.ui.theme.WarningBorder
import com.linkvyuh.app.ui.theme.WarningOrange

@Composable
fun LinkShieldScreen(
    state: LinkInspectionState,
    scanUiState: ScanUiState,
    backendUrl: String,
    onTriggerScan: (String) -> Unit,
    onConfigureBackendUrl: (String) -> Unit,
    onContinueToBrowser: (Uri, Boolean) -> Unit,
    onDismiss: () -> Unit,
    modifier: Modifier = Modifier,
    scanSessionId: Long = 0L,
    allowDeveloperControls: Boolean = BackendConfig.isBackendOverrideAllowed()
) {
    val context = LocalContext.current
    val scrollState = rememberScrollState()
    var showConfigDialog by remember { mutableStateOf(false) }

    Surface(
        modifier = modifier.fillMaxSize(),
        color = NavyBackground
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(scrollState)
                .padding(horizontal = 20.dp, vertical = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            // Header / App Identity
            AppHeader()

            Spacer(modifier = Modifier.height(20.dp))

            when (state) {
                is LinkInspectionState.Intercepted -> {
                    InterceptedLinkContent(
                        state = state,
                        scanUiState = scanUiState,
                        scanSessionId = scanSessionId,
                        backendUrl = backendUrl,
                        allowDeveloperControls = allowDeveloperControls,
                        onTriggerScan = onTriggerScan,
                        onOpenConfigDialog = {
                            if (allowDeveloperControls) {
                                showConfigDialog = true
                            }
                        },
                        onContinueToBrowser = onContinueToBrowser,
                        onDismiss = onDismiss,
                        onCopyUrl = { copyToClipboard(context, state.rawUrl) }
                    )
                }

                is LinkInspectionState.Standby -> {
                    StandbyContent(
                        backendUrl = backendUrl,
                        allowDeveloperControls = allowDeveloperControls,
                        onOpenConfigDialog = {
                            if (allowDeveloperControls) {
                                showConfigDialog = true
                            }
                        }
                    )
                }

                is LinkInspectionState.Invalid -> {
                    InvalidLinkContent(
                        state = state,
                        onDismiss = onDismiss
                    )
                }

                is LinkInspectionState.UnsupportedScheme -> {
                    UnsupportedSchemeContent(
                        state = state,
                        onDismiss = onDismiss
                    )
                }
            }
        }
    }

    if (allowDeveloperControls && showConfigDialog) {
        BackendConfigDialog(
            currentUrl = backendUrl,
            onSave = { newUrl ->
                onConfigureBackendUrl(newUrl)
                showConfigDialog = false
            },
            onDismiss = { showConfigDialog = false }
        )
    }
}

@Composable
private fun AppHeader() {
    Column(
        horizontalAlignment = Alignment.CenterHorizontally,
        modifier = Modifier.fillMaxWidth()
    ) {
        // Shield Emblem
        Box(
            contentAlignment = Alignment.Center,
            modifier = Modifier
                .size(54.dp)
                .clip(CircleShape)
                .background(NavySurfaceElevated)
                .border(1.5.dp, CyanAccent, CircleShape)
        ) {
            Text(
                text = "🛡",
                fontSize = 24.sp
            )
        }

        Spacer(modifier = Modifier.height(8.dp))

        Text(
            text = "LINKVYUH",
            color = TextPrimary,
            fontSize = 22.sp,
            fontWeight = FontWeight.Bold,
            letterSpacing = 2.sp
        )

        Text(
            text = "CYBERSECURITY LINK SHIELD",
            color = CyanAccent,
            fontSize = 11.sp,
            fontWeight = FontWeight.SemiBold,
            letterSpacing = 1.5.sp
        )
    }
}

@Composable
private fun InterceptedLinkContent(
    state: LinkInspectionState.Intercepted,
    scanUiState: ScanUiState,
    scanSessionId: Long,
    backendUrl: String,
    allowDeveloperControls: Boolean,
    onTriggerScan: (String) -> Unit,
    onOpenConfigDialog: () -> Unit,
    onContinueToBrowser: (Uri, Boolean) -> Unit,
    onDismiss: () -> Unit,
    onCopyUrl: () -> Unit
) {
    var pendingConfirmation by remember(state.rawUrl, scanSessionId, scanUiState) {
        mutableStateOf<PendingOverrideConfirmation?>(null)
    }

    LaunchedEffect(state.rawUrl, scanSessionId, scanUiState) {
        val current = pendingConfirmation
        if (current != null && !current.isValidFor(state.rawUrl, scanUiState, scanSessionId)) {
            pendingConfirmation = null
        }
    }

    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        // 1. Dynamic Security Status Banner
        SecurityStatusCard(
            scanUiState = scanUiState,
            backendUrl = backendUrl,
            allowDeveloperControls = allowDeveloperControls,
            onRetryScan = { onTriggerScan(state.rawUrl) }
        )

        Spacer(modifier = Modifier.height(16.dp))

        // 2. Intercepted Destination Details Card
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = NavySurface),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, NavyBorderActive, RoundedCornerShape(14.dp))
        ) {
            Column(
                modifier = Modifier.padding(16.dp)
            ) {
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text(
                        text = "TARGET DESTINATION",
                        color = TextMuted,
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        letterSpacing = 1.sp
                    )

                    // Protocol badge
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(6.dp))
                            .background(NavySurfaceElevated)
                            .border(
                                1.dp,
                                if (state.scheme == "https") CyanAccent else WarningOrange,
                                RoundedCornerShape(6.dp)
                            )
                            .padding(horizontal = 8.dp, vertical = 2.dp)
                    ) {
                        Text(
                            text = state.scheme.uppercase(),
                            color = if (state.scheme == "https") CyanGlow else WarningOrange,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Prominent Host Domain
                Text(
                    text = "Host Domain",
                    color = TextMuted,
                    fontSize = 11.sp
                )
                Text(
                    text = state.host,
                    color = TextPrimary,
                    fontSize = 18.sp,
                    fontWeight = FontWeight.Bold,
                    overflow = TextOverflow.Ellipsis,
                    maxLines = 2
                )

                Spacer(modifier = Modifier.height(10.dp))

                // Full URL Box
                Text(
                    text = "Full URL",
                    color = TextMuted,
                    fontSize = 11.sp
                )
                Spacer(modifier = Modifier.height(4.dp))
                Box(
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(8.dp))
                        .background(NavyBackground)
                        .border(1.dp, NavyBorder, RoundedCornerShape(8.dp))
                        .padding(10.dp)
                ) {
                    val urlScrollState = rememberScrollState()
                    Text(
                        text = state.rawUrl,
                        color = CyanGlow,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace,
                        modifier = Modifier.horizontalScroll(urlScrollState)
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                // Copy URL Button
                OutlinedButton(
                    onClick = onCopyUrl,
                    shape = RoundedCornerShape(8.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = CyanAccent),
                    modifier = Modifier.align(Alignment.End)
                ) {
                    Text("Copy link", fontSize = 12.sp)
                }
            }
        }

        if (allowDeveloperControls) {
            Spacer(modifier = Modifier.height(14.dp))

            // 3. Developer Backend Server Chip / Config Row (DEBUG only)
            BackendServerRow(
                backendUrl = backendUrl,
                onConfigure = onOpenConfigDialog
            )
        }

        Spacer(modifier = Modifier.height(20.dp))

        // 4. Adaptive Security Action Controls
        ActionButtonsSection(
            scanUiState = scanUiState,
            rawUrl = state.rawUrl,
            onTriggerScan = onTriggerScan,
            onContinueToBrowser = onContinueToBrowser,
            onShowOverrideConfirmDialog = { classification ->
                val candidate = PendingOverrideConfirmation(
                    targetUrl = state.rawUrl,
                    classification = classification,
                    scanSessionId = scanSessionId
                )
                if (candidate.isValidFor(state.rawUrl, scanUiState, scanSessionId)) {
                    pendingConfirmation = candidate
                }
            },
            onDismiss = onDismiss,
            targetUri = state.uri
        )
    }

    // Explicit Confirmation Dialog ONLY for non-malicious uncertain/suspicious states.
    // Validated against exact targetUrl, active classification, and scanSessionId.
    val activePending = pendingConfirmation?.takeIf {
        it.isValidFor(state.rawUrl, scanUiState, scanSessionId)
    }
    if (activePending != null) {
        val pendingOverride = activePending.classification
        val (dialogTitle, dialogBody) = when (pendingOverride) {
            RiskClassification.SUSPICIOUS -> Pair(
                "Open Suspicious Link?",
                "LINKVYUH detected suspicious risk indicators for this link. Opening it in an external browser may expose you to phishing or malicious content."
            )
            RiskClassification.PROVIDER_UNAVAILABLE -> Pair(
                "Open With Provider Unavailable?",
                "External threat-intelligence providers could not verify this link. Safety has NOT been established."
            )
            RiskClassification.INCOMPLETE_SCAN -> Pair(
                "Open After Incomplete Scan?",
                "Deep inspection or required security checks did not complete. Opening this link bypasses unverified checks."
            )
            else -> Pair(
                "Open Unverified Link?",
                "The security outcome is unknown or inconclusive. Safety has NOT been established."
            )
        }

        AlertDialog(
            onDismissRequest = { pendingConfirmation = null },
            containerColor = NavySurface,
            title = {
                Text(
                    text = dialogTitle,
                    color = if (pendingOverride == RiskClassification.SUSPICIOUS) DangerRed else WarningOrange,
                    fontWeight = FontWeight.Bold,
                    fontSize = 18.sp
                )
            },
            text = {
                Column {
                    Text(
                        text = dialogBody,
                        color = TextPrimary,
                        fontSize = 13.sp,
                        lineHeight = 18.sp
                    )
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "Destination: ${state.host}",
                        color = WarningOrange,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            },
            confirmButton = {
                Button(
                    onClick = {
                        pendingConfirmation = null
                        if (activePending.isValidFor(state.rawUrl, scanUiState, scanSessionId)) {
                            onContinueToBrowser(state.uri, true)
                        }
                    },
                    colors = ButtonDefaults.buttonColors(
                        containerColor = if (pendingOverride == RiskClassification.SUSPICIOUS) DangerRed else WarningOrange,
                        contentColor = Color.White
                    ),
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text(
                        "Open Anyway (Accept Risk)",
                        fontWeight = FontWeight.Bold
                    )
                }
            },
            dismissButton = {
                OutlinedButton(
                    onClick = { pendingConfirmation = null },
                    shape = RoundedCornerShape(8.dp)
                ) {
                    Text("Return to Safety", color = TextPrimary)
                }
            }
        )
    }
}

@Composable
private fun ActionButtonsSection(
    scanUiState: ScanUiState,
    rawUrl: String,
    onTriggerScan: (String) -> Unit,
    onContinueToBrowser: (Uri, Boolean) -> Unit,
    onShowOverrideConfirmDialog: (RiskClassification) -> Unit,
    onDismiss: () -> Unit,
    targetUri: Uri
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        when (scanUiState) {
            is ScanUiState.Idle -> {
                Button(
                    onClick = { onTriggerScan(rawUrl) },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = CyanAccent,
                        contentColor = NavyBackground
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                ) {
                    Text(
                        text = "Start Security Scan",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                OutlinedButton(
                    onClick = onDismiss,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TextSecondary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                ) {
                    Text("Cancel", fontSize = 14.sp)
                }
            }

            is ScanUiState.Loading -> {
                Button(
                    onClick = {},
                    enabled = false,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        disabledContainerColor = NavySurfaceElevated,
                        disabledContentColor = TextMuted
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                ) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        CircularProgressIndicator(
                            modifier = Modifier.size(18.dp),
                            color = CyanAccent,
                            strokeWidth = 2.dp
                        )
                        Spacer(modifier = Modifier.width(10.dp))
                        Text(
                            text = "Scanning link...",
                            fontWeight = FontWeight.Bold,
                            fontSize = 15.sp
                        )
                    }
                }

                Spacer(modifier = Modifier.height(10.dp))

                OutlinedButton(
                    onClick = onDismiss,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TextSecondary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                ) {
                    Text("Cancel and Return to Safety", fontSize = 14.sp)
                }
            }

            is ScanUiState.Error -> {
                Button(
                    onClick = { onTriggerScan(rawUrl) },
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.buttonColors(
                        containerColor = CyanAccent,
                        contentColor = NavyBackground
                    ),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(50.dp)
                ) {
                    Text(
                        text = "Retry Scan",
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold
                    )
                }

                Spacer(modifier = Modifier.height(10.dp))

                OutlinedButton(
                    onClick = onDismiss,
                    shape = RoundedCornerShape(10.dp),
                    colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
                    modifier = Modifier
                        .fillMaxWidth()
                        .height(46.dp)
                ) {
                    Text("Return to Safety", fontSize = 14.sp)
                }
            }

            is ScanUiState.Success -> {
                val classification = scanUiState.response.effectiveDecision.classification
                when (classification) {
                    RiskClassification.CONFIRMED_MALICIOUS -> {
                        Button(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = DangerRed,
                                contentColor = Color.White
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp)
                        ) {
                            Text(
                                text = "Return to Safety (Threat Blocked)",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = { onTriggerScan(rawUrl) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = CyanAccent),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Re-check with Backend", fontSize = 14.sp)
                        }
                    }

                    RiskClassification.SUSPICIOUS -> {
                        Button(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = DangerRed,
                                contentColor = Color.White
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp)
                        ) {
                            Text(
                                text = "Return to Safety (Recommended)",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = { onTriggerScan(rawUrl) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = CyanAccent),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Re-check with Backend", fontSize = 14.sp)
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = { onShowOverrideConfirmDialog(classification) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = DangerGlow),
                            border = androidx.compose.foundation.BorderStroke(1.dp, DangerBorder),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Open Anyway (Risks)...", fontSize = 13.sp)
                        }
                    }

                    RiskClassification.NO_KNOWN_THREAT_DETECTED -> {
                        Button(
                            onClick = { onContinueToBrowser(targetUri, false) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = BlueAction,
                                contentColor = Color.White
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp)
                        ) {
                            Text(
                                text = "Open in Browser",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = { onTriggerScan(rawUrl) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = CyanAccent),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Re-check with Backend", fontSize = 14.sp)
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = TextSecondary),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Cancel", fontSize = 14.sp)
                        }
                    }

                    RiskClassification.UNKNOWN,
                    RiskClassification.PROVIDER_UNAVAILABLE,
                    RiskClassification.INCOMPLETE_SCAN -> {
                        Button(
                            onClick = { onTriggerScan(rawUrl) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.buttonColors(
                                containerColor = CyanAccent,
                                contentColor = NavyBackground
                            ),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(50.dp)
                        ) {
                            Text(
                                text = "Retry Scan",
                                fontSize = 15.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = onDismiss,
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = TextPrimary),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Return to Safety", fontSize = 14.sp)
                        }

                        Spacer(modifier = Modifier.height(10.dp))

                        OutlinedButton(
                            onClick = { onShowOverrideConfirmDialog(classification) },
                            shape = RoundedCornerShape(10.dp),
                            colors = ButtonDefaults.outlinedButtonColors(contentColor = WarningOrange),
                            border = androidx.compose.foundation.BorderStroke(1.dp, WarningBorder),
                            modifier = Modifier
                                .fillMaxWidth()
                                .height(46.dp)
                        ) {
                            Text("Open Anyway (Unverified)...", fontSize = 13.sp)
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun SecurityStatusCard(
    scanUiState: ScanUiState,
    backendUrl: String,
    allowDeveloperControls: Boolean,
    onRetryScan: () -> Unit
) {
    when (scanUiState) {
        is ScanUiState.Idle -> {
            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = StatusPendingBg),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, StatusPendingBorder, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Box(
                            modifier = Modifier
                                .size(10.dp)
                                .clip(CircleShape)
                                .background(StatusPendingYellow)
                        )
                        Spacer(modifier = Modifier.width(8.dp))
                        Text(
                            text = "SCAN PENDING",
                            color = StatusPendingYellow,
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            letterSpacing = 1.sp
                        )
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    Text(
                        text = "Link intercepted — preparing security scan.",
                        color = StatusPendingYellow,
                        fontSize = 14.sp,
                        fontWeight = FontWeight.SemiBold,
                        lineHeight = 19.sp
                    )

                    Spacer(modifier = Modifier.height(6.dp))

                    Text(
                        text = "Browser opening stays blocked until LINKVYUH completes URL, threat-intelligence, and inspection analysis.",
                        color = TextSecondary,
                        fontSize = 12.sp,
                        lineHeight = 16.sp
                    )
                }
            }
        }

        is ScanUiState.Loading -> {
            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = NavySurfaceElevated),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, CyanAccent, RoundedCornerShape(12.dp))
            ) {
                Column(
                    modifier = Modifier.padding(18.dp),
                    horizontalAlignment = Alignment.CenterHorizontally
                ) {
                    CircularProgressIndicator(
                        color = CyanAccent,
                        modifier = Modifier.size(32.dp),
                        strokeWidth = 3.dp
                    )

                    Spacer(modifier = Modifier.height(12.dp))

                    Text(
                        text = "Checking this link...",
                        color = TextPrimary,
                        fontSize = 15.sp,
                        fontWeight = FontWeight.Bold
                    )

                    Spacer(modifier = Modifier.height(4.dp))

                    Text(
                        text = if (allowDeveloperControls) {
                            "Running URL analysis, threat intel, and deep inspection via $backendUrl"
                        } else {
                            "Running URL analysis, threat intelligence, and deep security checks..."
                        },
                        color = TextSecondary,
                        fontSize = 11.sp,
                        textAlign = TextAlign.Center
                    )
                }
            }
        }

        is ScanUiState.Success -> {
            val response = scanUiState.response
            val effective = response.effectiveDecision

            when (effective.classification) {
                RiskClassification.CONFIRMED_MALICIOUS -> {
                    ConfirmedMaliciousCard(response = response)
                }
                RiskClassification.SUSPICIOUS -> {
                    SuspiciousVerdictCard(response = response)
                }
                RiskClassification.NO_KNOWN_THREAT_DETECTED -> {
                    NoKnownThreatVerdictCard(response = response)
                }
                RiskClassification.UNKNOWN,
                RiskClassification.PROVIDER_UNAVAILABLE,
                RiskClassification.INCOMPLETE_SCAN -> {
                    UncertainDecisionCard(
                        response = response,
                        classification = effective.classification
                    )
                }
            }
        }

        is ScanUiState.Error -> {
            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = WarningBg),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, WarningBorder, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.SpaceBetween,
                        verticalAlignment = Alignment.CenterVertically
                    ) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            Box(
                                modifier = Modifier
                                    .size(10.dp)
                                    .clip(CircleShape)
                                    .background(WarningOrange)
                            )
                            Spacer(modifier = Modifier.width(8.dp))
                            Text(
                                text = "SCAN FAILED — BLOCKED",
                                color = WarningOrange,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold,
                                letterSpacing = 1.sp
                            )
                        }

                        if (scanUiState.statusCode != null) {
                            Text(
                                text = "HTTP ${scanUiState.statusCode}",
                                color = WarningOrange,
                                fontSize = 11.sp,
                                fontWeight = FontWeight.Bold
                            )
                        }
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    Text(
                        text = scanUiState.message,
                        color = TextPrimary,
                        fontSize = 13.sp,
                        lineHeight = 18.sp
                    )

                    Spacer(modifier = Modifier.height(8.dp))

                    Text(
                        text = "Notice: Security check could not be completed. External browser opening is blocked until a scan finishes.",
                        color = TextMuted,
                        fontSize = 11.sp,
                        lineHeight = 15.sp
                    )

                    Spacer(modifier = Modifier.height(10.dp))

                    OutlinedButton(
                        onClick = onRetryScan,
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = WarningOrange),
                        modifier = Modifier.align(Alignment.End)
                    ) {
                        Text("Retry Scan", fontSize = 12.sp)
                    }
                }
            }
        }
    }
}

@Composable
private fun ConfirmedMaliciousCard(response: ScanResponse) {
    val sources = response.resolveConfirmedThreatSources()
    val sourceLabel = if (sources.isNotEmpty()) {
        sources.joinToString(", ")
    } else {
        "Active threat intelligence"
    }

    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = DangerBg),
        modifier = Modifier
            .fillMaxWidth()
            .border(2.dp, DangerRed, RoundedCornerShape(12.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            DecisionCardHeader(
                title = "CONFIRMED MALICIOUS",
                badgeText = "CRITICAL ${response.effectiveRiskScore}/100",
                accentColor = DangerRed,
                badgeBorderColor = DangerRed
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = response.riskDecision?.headline?.takeIf { it.isNotBlank() }
                    ?: response.displayExplanation.ifBlank {
                        "Confirmed malicious link detected. External browser launch is blocked."
                    },
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                lineHeight = 18.sp
            )

            Spacer(modifier = Modifier.height(8.dp))

            Text(
                text = "Confirmed by: $sourceLabel. Never enter credentials, passwords, or personal information on this site.",
                color = DangerGlow,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )

            RiskEvidenceSection(response = response, accentColor = DangerRed)
        }
    }
}

@Composable
private fun SuspiciousVerdictCard(response: ScanResponse) {
    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = DangerBg),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.5.dp, DangerBorderActive, RoundedCornerShape(12.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            DecisionCardHeader(
                title = "SUSPICIOUS LINK DETECTED",
                badgeText = "RISK ${response.effectiveRiskScore}/100",
                accentColor = DangerRed,
                badgeBorderColor = DangerBorderActive
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = response.riskDecision?.headline?.takeIf { it.isNotBlank() }
                    ?: response.displayExplanation,
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                lineHeight = 18.sp
            )

            RiskEvidenceSection(response = response, accentColor = DangerRed)

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = "Warning: Suspicious risk signals were detected. Proceeding requires explicit risk confirmation.",
                color = DangerGlow,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )
        }
    }
}

@Composable
private fun NoKnownThreatVerdictCard(response: ScanResponse) {
    val effective = response.effectiveDecision
    val scanModeLabel = response.riskDecision?.scanMode?.uppercase()
        ?: if (effective.hasDeepInspection) "DEEP" else "BASIC"

    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = StatusSuccessBg),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, StatusSuccessBorder, RoundedCornerShape(12.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            DecisionCardHeader(
                title = "NO KNOWN THREAT DETECTED ($scanModeLabel)",
                badgeText = "RISK ${response.effectiveRiskScore}/100",
                accentColor = StatusSuccessCyan,
                badgeBorderColor = StatusSuccessBorder
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = "No known threat detected. This does not guarantee that the website is safe.",
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                lineHeight = 18.sp
            )

            val detailLine = response.riskDecision?.headline?.takeIf { it.isNotBlank() }
                ?: response.displayExplanation
            if (detailLine.isNotBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = detailLine,
                    color = TextSecondary,
                    fontSize = 12.sp,
                    lineHeight = 16.sp
                )
            }

            if (effective.fallbackNote != null) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = effective.fallbackNote,
                    color = StatusPendingYellow,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }

            RiskEvidenceSection(response = response, accentColor = StatusSuccessCyan)
        }
    }
}

@Composable
private fun UncertainDecisionCard(
    response: ScanResponse,
    classification: RiskClassification
) {
    val effective = response.effectiveDecision
    val (title, subtitle) = when (classification) {
        RiskClassification.PROVIDER_UNAVAILABLE -> Pair(
            "PROVIDER UNAVAILABLE",
            "External threat-intelligence providers could not verify this link. Safety could not be established."
        )
        RiskClassification.INCOMPLETE_SCAN -> Pair(
            "INCOMPLETE SCAN",
            "Required scan stages or deep inspection did not complete. Missing checks do not indicate safety."
        )
        else -> Pair(
            if (effective.malformedRiskDecision) "UNKNOWN DECISION (FAIL-CLOSED)" else "ANALYSIS INCONCLUSIVE",
            "Safety could not be established for this link. Never treat an unknown result as safe."
        )
    }

    val badgeLabel = when (classification) {
        RiskClassification.PROVIDER_UNAVAILABLE -> "UNAVAILABLE"
        RiskClassification.INCOMPLETE_SCAN -> "INCOMPLETE"
        else -> "UNKNOWN"
    }

    Card(
        shape = RoundedCornerShape(12.dp),
        colors = CardDefaults.cardColors(containerColor = StatusPendingBg),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, StatusPendingBorder, RoundedCornerShape(12.dp))
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            DecisionCardHeader(
                title = title,
                badgeText = "$badgeLabel • ${response.effectiveRiskScore}/100",
                accentColor = StatusPendingYellow,
                badgeBorderColor = StatusPendingBorder
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = response.riskDecision?.headline?.takeIf { it.isNotBlank() }
                    ?: response.displayExplanation.ifBlank { subtitle },
                color = TextPrimary,
                fontSize = 13.sp,
                fontWeight = FontWeight.Medium,
                lineHeight = 18.sp
            )

            Spacer(modifier = Modifier.height(6.dp))

            Text(
                text = subtitle,
                color = StatusPendingYellow,
                fontSize = 11.sp,
                lineHeight = 15.sp
            )

            RiskEvidenceSection(response = response, accentColor = StatusPendingYellow)
        }
    }
}

@Composable
private fun DecisionCardHeader(
    title: String,
    badgeText: String,
    accentColor: Color,
    badgeBorderColor: Color
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Row(
            verticalAlignment = Alignment.CenterVertically,
            modifier = Modifier.weight(1f)
        ) {
            Box(
                modifier = Modifier
                    .size(10.dp)
                    .clip(CircleShape)
                    .background(accentColor)
            )
            Spacer(modifier = Modifier.width(8.dp))
            Text(
                text = title,
                color = accentColor,
                fontSize = 11.sp,
                fontWeight = FontWeight.ExtraBold,
                letterSpacing = 0.8.sp
            )
        }

        Spacer(modifier = Modifier.width(8.dp))

        Box(
            modifier = Modifier
                .clip(RoundedCornerShape(6.dp))
                .background(NavySurface)
                .border(1.dp, badgeBorderColor, RoundedCornerShape(6.dp))
                .padding(horizontal = 8.dp, vertical = 2.dp)
        ) {
            Text(
                text = badgeText,
                color = accentColor,
                fontSize = 10.sp,
                fontWeight = FontWeight.Bold
            )
        }
    }
}

@Composable
private fun RiskEvidenceSection(
    response: ScanResponse,
    accentColor: Color
) {
    val decision = response.riskDecision
    if (decision != null) {
        Spacer(modifier = Modifier.height(10.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            decision.riskBand?.takeIf { it.isNotBlank() }?.let { band ->
                MetadataPill(label = "BAND: ${band.uppercase()}", color = accentColor)
            }
            decision.confidence?.takeIf { it.isNotBlank() }?.let { conf ->
                MetadataPill(label = "CONF: ${conf.uppercase()}", color = CyanGlow)
            }
            decision.scanMode?.takeIf { it.isNotBlank() }?.let { mode ->
                MetadataPill(label = "MODE: ${mode.uppercase()}", color = TextPrimary)
            }
        }

        val safeReasons = decision.safeReasons
        if (safeReasons.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Key Reasons",
                color = accentColor,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(4.dp))
            safeReasons.take(4).forEach { reason ->
                Text(
                    text = "• $reason",
                    color = TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }
        }

        val safeFactors = decision.safeFactors
        if (safeFactors.isNotEmpty()) {
            Spacer(modifier = Modifier.height(8.dp))
            Text(
                text = "Top Risk Factors (${safeFactors.size})",
                color = accentColor,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold
            )
            Spacer(modifier = Modifier.height(4.dp))
            safeFactors.take(4).forEach { factor ->
                FactorItemRow(factor = factor)
                Spacer(modifier = Modifier.height(4.dp))
            }
        }

        val coverageText = formatCoverageSummary(decision.coverage)
        if (coverageText.isNotBlank()) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Coverage: $coverageText",
                color = TextMuted,
                fontSize = 10.sp,
                lineHeight = 14.sp
            )
        }

        val safeGaps = decision.safeGaps
        if (safeGaps.isNotEmpty()) {
            Spacer(modifier = Modifier.height(6.dp))
            Text(
                text = "Verification Gaps: ${safeGaps.joinToString(", ")}",
                color = WarningOrange,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace,
                lineHeight = 14.sp
            )
        }
    }

    response.deepInspection?.let { deep ->
        Spacer(modifier = Modifier.height(10.dp))
        DeepInspectionSection(deep = deep)
    }

    if (response.threatIntel != null) {
        Spacer(modifier = Modifier.height(10.dp))
        ThreatIntelSection(threatIntel = response.threatIntel)
    } else if (response.reputation != null) {
        Spacer(modifier = Modifier.height(10.dp))
        ReputationStatusSection(reputation = response.reputation)
    }

    if (response.safeSignals.isNotEmpty()) {
        Spacer(modifier = Modifier.height(10.dp))
        Text(
            text = "LOCAL URL HEURISTICS — INDIVIDUAL SIGNAL SEVERITY (${response.safeSignals.size})",
            color = accentColor,
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
        Text(
            text = "Individual heuristic severity is separate from the overall risk decision and band above.",
            color = TextMuted,
            fontSize = 10.sp,
            lineHeight = 13.sp
        )
        Spacer(modifier = Modifier.height(4.dp))
        response.safeSignals.forEach { signal ->
            SignalItemCard(signal = signal)
            Spacer(modifier = Modifier.height(6.dp))
        }
    }

    if (response.scanId.isNotBlank() || response.scannedAt.isNotBlank()) {
        Spacer(modifier = Modifier.height(8.dp))
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            if (response.scanId.isNotBlank()) {
                Text(
                    text = "ID: ${response.scanId.take(8)}...",
                    color = TextMuted,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
            if (response.scannedAt.isNotBlank()) {
                Text(
                    text = response.scannedAt.take(19).replace("T", " "),
                    color = TextMuted,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace
                )
            }
        }
    }
}

@Composable
private fun MetadataPill(label: String, color: Color) {
    Box(
        modifier = Modifier
            .clip(RoundedCornerShape(4.dp))
            .background(NavySurfaceElevated)
            .border(1.dp, NavyBorder, RoundedCornerShape(4.dp))
            .padding(horizontal = 6.dp, vertical = 2.dp)
    ) {
        Text(
            text = label,
            color = color,
            fontSize = 9.sp,
            fontWeight = FontWeight.Bold,
            fontFamily = FontFamily.Monospace
        )
    }
}

@Composable
private fun FactorItemRow(factor: DecisionFactor) {
    val label = factor.summary?.takeIf { it.isNotBlank() }
        ?: factor.ruleId?.takeIf { it.isNotBlank() }
        ?: factor.group?.takeIf { it.isNotBlank() }
        ?: "Risk indicator"
    val metaParts = listOfNotNull(
        factor.group?.takeIf { it.isNotBlank() }?.uppercase(),
        factor.points?.let { if (it >= 0) "+$it pts" else "$it pts" }
    )
    Row(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(6.dp))
            .background(NavySurface)
            .border(1.dp, NavyBorder, RoundedCornerShape(6.dp))
            .padding(horizontal = 8.dp, vertical = 6.dp),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically
    ) {
        Text(
            text = label,
            color = TextSecondary,
            fontSize = 11.sp,
            modifier = Modifier.weight(1f)
        )
        if (metaParts.isNotEmpty()) {
            Spacer(modifier = Modifier.width(6.dp))
            Text(
                text = metaParts.joinToString(" • "),
                color = TextMuted,
                fontSize = 10.sp,
                fontFamily = FontFamily.Monospace
            )
        }
    }
}

@Composable
private fun DeepInspectionSection(deep: DeepInspectionSummary) {
    val statusText = deep.status?.uppercase() ?: "UNKNOWN"
    val borderColor = if (deep.status?.lowercase() == "completed" && deep.evidenceComplete == true) {
        StatusSuccessBorder
    } else {
        WarningBorder
    }
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(NavySurfaceElevated)
            .border(1.dp, borderColor, RoundedCornerShape(8.dp))
            .padding(10.dp)
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "DEEP INSPECTION",
                    color = CyanAccent,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = statusText,
                    color = if (deep.status?.lowercase() == "completed") StatusSuccessCyan else WarningOrange,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
            Spacer(modifier = Modifier.height(4.dp))
            val safeTimings = deep.safeTimingsMs
            val timingParts = listOfNotNull(
                safeTimings["fetch"]?.let { "fetch ${it.toLong()}ms" },
                safeTimings["worker"]?.let { "worker ${it.toLong()}ms" },
                safeTimings["total"]?.let { "total ${it.toLong()}ms" }
            )
            val detailParts = buildList {
                deep.redirectCount?.let { add("redirects=$it") }
                deep.evidenceComplete?.let { add("evidence_complete=$it") }
                deep.staticScanComplete?.let { add("static_complete=$it") }
                deep.scoreReliable?.let { add("score_reliable=$it") }
                if (timingParts.isNotEmpty()) add(timingParts.joinToString(", "))
            }
            if (detailParts.isNotEmpty()) {
                Text(
                    text = detailParts.joinToString(" • "),
                    color = TextSecondary,
                    fontSize = 10.sp,
                    fontFamily = FontFamily.Monospace,
                    lineHeight = 14.sp
                )
            }
            val safeErrors = deep.safeErrors
            if (safeErrors.isNotEmpty()) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Errors: ${safeErrors.joinToString(", ")}",
                    color = WarningOrange,
                    fontSize = 10.sp,
                    lineHeight = 14.sp
                )
            }
        }
    }
}

@Composable
private fun ThreatIntelSection(threatIntel: ThreatIntelSummary) {
    val summaryLabel = threatIntel.summaryVerdict?.uppercase() ?: "UNKNOWN"
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(NavySurfaceElevated)
            .border(1.dp, NavyBorder, RoundedCornerShape(8.dp))
            .padding(10.dp)
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "THREAT INTELLIGENCE",
                    color = CyanAccent,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
                Text(
                    text = summaryLabel,
                    color = when (threatIntel.summaryVerdict?.lowercase()) {
                        "known_malicious" -> DangerRed
                        "no_known_threat_by_all_enabled" -> StatusSuccessCyan
                        "all_providers_failed" -> WarningOrange
                        else -> StatusPendingYellow
                    },
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )
            }
            val safeProviders = threatIntel.safeProviders
            if (safeProviders.isNotEmpty()) {
                Spacer(modifier = Modifier.height(6.dp))
                safeProviders.forEach { item ->
                    val name = item.providerId?.uppercase() ?: "PROVIDER"
                    val verdict = item.verdict?.uppercase() ?: item.status?.uppercase() ?: "UNKNOWN"
                    val cacheLabel = if (item.cached == true) " (cached)" else ""
                    Text(
                        text = "• $name: $verdict$cacheLabel",
                        color = TextSecondary,
                        fontSize = 10.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }
    }
}

private fun formatCoverageSummary(coverage: CoverageReport?): String {
    if (coverage == null) return ""
    return listOfNotNull(
        coverage.urlStructure?.takeIf { it.isNotBlank() }?.let { "url=$it" },
        coverage.reputation?.takeIf { it.isNotBlank() }?.let { "reputation=$it" },
        coverage.fetchAndRedirects?.takeIf { it.isNotBlank() }?.let { "redirects=$it" },
        coverage.contentAnalysis?.takeIf { it.isNotBlank() }?.let { "content=$it" },
        coverage.staticScan?.takeIf { it.isNotBlank() }?.let { "static=$it" }
    ).joinToString(", ")
}

@Composable
private fun SignalItemCard(signal: DetectedSignal) {
    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(NavySurface)
            .border(1.dp, DangerBorder, RoundedCornerShape(8.dp))
            .padding(10.dp)
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = signal.rule.replace("_", " ").uppercase(),
                    color = DangerGlow,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )

                // Individual severity & heuristic score pill
                Row(
                    horizontalArrangement = Arrangement.spacedBy(4.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    if (signal.score > 0) {
                        Box(
                            modifier = Modifier
                                .clip(RoundedCornerShape(4.dp))
                                .background(NavySurfaceElevated)
                                .border(1.dp, NavyBorder, RoundedCornerShape(4.dp))
                                .padding(horizontal = 5.dp, vertical = 1.dp)
                        ) {
                            Text(
                                text = "+${signal.score} pts",
                                color = TextSecondary,
                                fontSize = 9.sp,
                                fontWeight = FontWeight.Bold,
                                fontFamily = FontFamily.Monospace
                            )
                        }
                    }
                    Box(
                        modifier = Modifier
                            .clip(RoundedCornerShape(4.dp))
                            .background(
                                when (signal.severity.lowercase()) {
                                    "high" -> DangerRed
                                    "medium" -> WarningOrange
                                    else -> StatusPendingYellow
                                }
                            )
                            .padding(horizontal = 6.dp, vertical = 1.dp)
                    ) {
                        Text(
                            text = signal.severity.uppercase(),
                            color = NavyBackground,
                            fontSize = 9.sp,
                            fontWeight = FontWeight.ExtraBold
                        )
                    }
                }
            }

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = signal.description,
                color = TextSecondary,
                fontSize = 12.sp,
                lineHeight = 16.sp
            )
        }
    }
}

@Composable
private fun ReputationStatusSection(reputation: ReputationInfo) {
    val sourceName = if (reputation.source.isNotBlank() && !reputation.isNotConfigured) {
        reputation.source.uppercase()
    } else {
        "THREAT INTELLIGENCE"
    }

    Box(
        modifier = Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(8.dp))
            .background(NavySurfaceElevated)
            .border(
                1.dp,
                when {
                    reputation.isKnownMalicious -> DangerRed
                    reputation.isNoKnownThreat -> StatusSuccessCyan
                    reputation.isProviderError -> WarningOrange
                    else -> NavyBorder
                },
                RoundedCornerShape(8.dp)
            )
            .padding(10.dp)
    ) {
        Column {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.SpaceBetween,
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = "FEED: $sourceName",
                    color = when {
                        reputation.isKnownMalicious -> DangerRed
                        reputation.isNoKnownThreat -> StatusSuccessCyan
                        reputation.isProviderError -> WarningOrange
                        else -> TextMuted
                    },
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    fontFamily = FontFamily.Monospace
                )

                Box(
                    modifier = Modifier
                        .clip(RoundedCornerShape(4.dp))
                        .background(
                            when {
                                reputation.isKnownMalicious -> DangerRed
                                reputation.isNoKnownThreat -> StatusSuccessCyan
                                reputation.isProviderError -> WarningOrange
                                else -> StatusPendingYellow
                            }
                        )
                        .padding(horizontal = 6.dp, vertical = 1.dp)
                ) {
                    Text(
                        text = when {
                            reputation.isKnownMalicious -> "KNOWN MALICIOUS"
                            reputation.isNoKnownThreat -> "NO KNOWN THREAT"
                            reputation.isProviderError -> "QUERY ERROR"
                            reputation.isNotConfigured -> "NOT CONFIGURED"
                            else -> "INCONCLUSIVE"
                        },
                        color = NavyBackground,
                        fontSize = 9.sp,
                        fontWeight = FontWeight.ExtraBold
                    )
                }
            }

            if (reputation.safeDetails.isNotBlank()) {
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = reputation.safeDetails,
                    color = TextSecondary,
                    fontSize = 11.sp,
                    lineHeight = 15.sp
                )
            }
        }
    }
}

@Composable
private fun BackendServerRow(
    backendUrl: String,
    onConfigure: () -> Unit
) {
    Card(
        shape = RoundedCornerShape(10.dp),
        colors = CardDefaults.cardColors(containerColor = NavySurface),
        modifier = Modifier
            .fillMaxWidth()
            .border(1.dp, NavyBorder, RoundedCornerShape(10.dp))
            .clickable { onConfigure() }
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(horizontal = 14.dp, vertical = 10.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(
                    text = "BACKEND SERVICE",
                    color = TextMuted,
                    fontSize = 10.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 1.sp
                )
                Text(
                    text = backendUrl,
                    color = CyanAccent,
                    fontSize = 12.sp,
                    fontFamily = FontFamily.Monospace,
                    maxLines = 1,
                    overflow = TextOverflow.Ellipsis
                )
            }

            Box(
                modifier = Modifier
                    .clip(RoundedCornerShape(6.dp))
                    .background(NavySurfaceElevated)
                    .padding(horizontal = 10.dp, vertical = 4.dp)
            ) {
                Text(
                    text = "Configure",
                    color = TextPrimary,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold
                )
            }
        }
    }
}

@Composable
private fun StandbyContent(
    backendUrl: String,
    allowDeveloperControls: Boolean,
    onOpenConfigDialog: () -> Unit
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(vertical = 12.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = NavySurface),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, NavyBorder, RoundedCornerShape(14.dp))
        ) {
            Column(
                modifier = Modifier.padding(20.dp),
                horizontalAlignment = Alignment.CenterHorizontally
            ) {
                Box(
                    contentAlignment = Alignment.Center,
                    modifier = Modifier
                        .size(44.dp)
                        .clip(CircleShape)
                        .background(NavySurfaceElevated)
                        .border(1.dp, CyanAccent, CircleShape)
                ) {
                    Text("✓", color = CyanAccent, fontSize = 20.sp, fontWeight = FontWeight.Bold)
                }

                Spacer(modifier = Modifier.height(14.dp))

                Text(
                    text = "Protection Standby Mode",
                    color = TextPrimary,
                    fontSize = 17.sp,
                    fontWeight = FontWeight.Bold
                )

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "LINKVYUH is ready to intercept external links.",
                    color = CyanAccent,
                    fontSize = 13.sp,
                    fontWeight = FontWeight.Medium,
                    textAlign = TextAlign.Center
                )

                Spacer(modifier = Modifier.height(12.dp))

                Text(
                    text = "When you tap an HTTP or HTTPS link in an app (such as WhatsApp, Messages, or Gmail), select LINKVYUH to verify the destination before your browser opens it.",
                    color = TextSecondary,
                    fontSize = 13.sp,
                    lineHeight = 19.sp,
                    textAlign = TextAlign.Center
                )
            }
        }

        if (allowDeveloperControls) {
            Spacer(modifier = Modifier.height(16.dp))

            // Developer Backend Server config chip (DEBUG only)
            BackendServerRow(
                backendUrl = backendUrl,
                onConfigure = onOpenConfigDialog
            )

            Spacer(modifier = Modifier.height(16.dp))

            // Developer test instructions card (DEBUG only)
            Card(
                shape = RoundedCornerShape(12.dp),
                colors = CardDefaults.cardColors(containerColor = NavySurfaceElevated),
                modifier = Modifier
                    .fillMaxWidth()
                    .border(1.dp, NavyBorderActive, RoundedCornerShape(12.dp))
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = "How to test Milestone 005:",
                        color = TextPrimary,
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold
                    )
                    Spacer(modifier = Modifier.height(8.dp))
                    Text(
                        text = "1. Ensure FastAPI backend is running: uvicorn main:app --host 0.0.0.0 --port 8000 --no-proxy-headers\n" +
                                "2. Set Backend Service above to your PC's IP (e.g. http://192.168.10.4:8000) or emulator default (http://10.0.2.2:8000).\n" +
                                "3. Test a normal link (e.g. https://www.google.com) -> 'No suspicious patterns detected'.\n" +
                                "4. Test a suspicious link (e.g. http://192.168.1.10/login) -> Clear warning screen with detected signals.",
                        color = TextSecondary,
                        fontSize = 12.sp,
                        lineHeight = 18.sp
                    )
                }
            }
        }
    }
}

@Composable
private fun InvalidLinkContent(
    state: LinkInspectionState.Invalid,
    onDismiss: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = WarningBg),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, WarningBorder, RoundedCornerShape(14.dp))
        ) {
            Column(modifier = Modifier.padding(18.dp)) {
                Text(
                    text = "Invalid Link Format",
                    color = WarningOrange,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = state.reason,
                    color = TextPrimary,
                    fontSize = 13.sp,
                    lineHeight = 18.sp
                )

                val preview = LinkValidator.sanitizeRawInputPreview(state.rawInput)
                if (!preview.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = "Received input: $preview",
                        color = TextMuted,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        Button(
            onClick = onDismiss,
            shape = RoundedCornerShape(10.dp),
            colors = ButtonDefaults.buttonColors(containerColor = NavySurfaceElevated),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
        ) {
            Text("Dismiss", color = TextPrimary, fontSize = 15.sp)
        }
    }
}

@Composable
private fun UnsupportedSchemeContent(
    state: LinkInspectionState.UnsupportedScheme,
    onDismiss: () -> Unit
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Card(
            shape = RoundedCornerShape(14.dp),
            colors = CardDefaults.cardColors(containerColor = WarningBg),
            modifier = Modifier
                .fillMaxWidth()
                .border(1.dp, WarningBorder, RoundedCornerShape(14.dp))
        ) {
            Column(modifier = Modifier.padding(18.dp)) {
                Text(
                    text = "Unsupported Protocol Scheme",
                    color = WarningOrange,
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold
                )

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "LINKVYUH currently inspects web links using 'http://' or 'https://'. The intercepted link uses '${state.scheme ?: "unknown"}://'.",
                    color = TextPrimary,
                    fontSize = 13.sp,
                    lineHeight = 18.sp
                )

                val preview = LinkValidator.sanitizeRawInputPreview(state.rawInput)
                if (!preview.isNullOrBlank()) {
                    Spacer(modifier = Modifier.height(10.dp))
                    Text(
                        text = preview,
                        color = TextMuted,
                        fontSize = 12.sp,
                        fontFamily = FontFamily.Monospace
                    )
                }
            }
        }

        Spacer(modifier = Modifier.height(24.dp))

        Button(
            onClick = onDismiss,
            shape = RoundedCornerShape(10.dp),
            colors = ButtonDefaults.buttonColors(containerColor = NavySurfaceElevated),
            modifier = Modifier
                .fillMaxWidth()
                .height(48.dp)
        ) {
            Text("Dismiss", color = TextPrimary, fontSize = 15.sp)
        }
    }
}

@Composable
fun BackendConfigDialog(
    currentUrl: String,
    onSave: (String) -> Unit,
    onDismiss: () -> Unit
) {
    var urlInput by remember { mutableStateOf(currentUrl) }

    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = NavySurface,
        title = {
            Text(
                text = "Backend Service Configuration",
                color = TextPrimary,
                fontSize = 18.sp,
                fontWeight = FontWeight.Bold
            )
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Set the FastAPI backend URL for development:",
                    color = TextSecondary,
                    fontSize = 13.sp
                )

                Spacer(modifier = Modifier.height(12.dp))

                OutlinedTextField(
                    value = urlInput,
                    onValueChange = { urlInput = it },
                    label = { Text("Base URL", color = TextMuted) },
                    singleLine = true,
                    colors = OutlinedTextFieldDefaults.colors(
                        focusedTextColor = TextPrimary,
                        unfocusedTextColor = TextPrimary,
                        focusedBorderColor = CyanAccent,
                        unfocusedBorderColor = NavyBorder,
                        cursorColor = CyanAccent
                    ),
                    modifier = Modifier.fillMaxWidth()
                )

                Spacer(modifier = Modifier.height(14.dp))

                Text(
                    text = "Quick Presets:",
                    color = TextMuted,
                    fontSize = 11.sp,
                    fontWeight = FontWeight.SemiBold
                )

                Spacer(modifier = Modifier.height(6.dp))

                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    OutlinedButton(
                        onClick = { urlInput = BackendConfig.PRESET_EMULATOR },
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = CyanAccent),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Emulator", fontSize = 11.sp)
                    }

                    OutlinedButton(
                        onClick = { urlInput = BackendConfig.PRESET_LOCAL_PC },
                        shape = RoundedCornerShape(8.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = CyanAccent),
                        modifier = Modifier.weight(1f)
                    ) {
                        Text("Local Wi-Fi", fontSize = 11.sp)
                    }
                }
            }
        },
        confirmButton = {
            Button(
                onClick = { onSave(urlInput) },
                colors = ButtonDefaults.buttonColors(containerColor = CyanAccent, contentColor = NavyBackground),
                shape = RoundedCornerShape(8.dp)
            ) {
                Text("Save", fontWeight = FontWeight.Bold)
            }
        },
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = TextSecondary)
            }
        }
    )
}

private fun copyToClipboard(context: Context, text: String) {
    val clipboard = context.getSystemService(Context.CLIPBOARD_SERVICE) as? ClipboardManager
    val clip = ClipData.newPlainText("Link", text)
    clipboard?.setPrimaryClip(clip)
    Toast.makeText(context, "Link copied to clipboard", Toast.LENGTH_SHORT).show()
}
