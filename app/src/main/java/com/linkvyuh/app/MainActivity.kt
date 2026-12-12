package com.linkvyuh.app

import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.widget.Toast
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableLongStateOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.lifecycle.lifecycleScope
import com.linkvyuh.app.config.BackendConfig
import com.linkvyuh.app.domain.BrowserLaunchGate
import com.linkvyuh.app.domain.LinkValidator
import com.linkvyuh.app.domain.ScanSessionGuard
import com.linkvyuh.app.launcher.BrowserApp
import com.linkvyuh.app.launcher.BrowserLaunchResult
import com.linkvyuh.app.launcher.BrowserLauncher
import com.linkvyuh.app.model.LinkInspectionState
import com.linkvyuh.app.model.ScanUiState
import com.linkvyuh.app.network.NetworkResult
import com.linkvyuh.app.network.ScanRepository
import com.linkvyuh.app.ui.screens.LinkShieldScreen
import com.linkvyuh.app.ui.theme.BlueAction
import com.linkvyuh.app.ui.theme.LINKVYUHTheme
import com.linkvyuh.app.ui.theme.NavySurface
import com.linkvyuh.app.ui.theme.TextPrimary
import com.linkvyuh.app.ui.theme.TextSecondary
import kotlinx.coroutines.Job
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {

    private var linkInspectionState by mutableStateOf<LinkInspectionState>(LinkInspectionState.Standby)
    private var scanUiState by mutableStateOf<ScanUiState>(ScanUiState.Idle)
    private var backendUrl by mutableStateOf("")
    private var browserChoiceDialogData by mutableStateOf<Triple<List<BrowserApp>, Uri, Boolean>?>(null)

    private lateinit var scanRepository: ScanRepository
    private val scanSessionGuard = ScanSessionGuard()
    private var currentScanSessionId by mutableLongStateOf(0L)
    private var activeScanJob: Job? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()

        scanRepository = ScanRepository(applicationContext)
        backendUrl = if (BackendConfig.isBackendOverrideAllowed()) BackendConfig.getBaseUrl(this) else ""
        processIncomingIntent(intent)

        setContent {
            LINKVYUHTheme {
                Scaffold(modifier = Modifier.fillMaxSize()) { innerPadding ->
                    LinkShieldScreen(
                        state = linkInspectionState,
                        scanUiState = scanUiState,
                        scanSessionId = currentScanSessionId,
                        backendUrl = backendUrl,
                        allowDeveloperControls = BackendConfig.isBackendOverrideAllowed(),
                        onTriggerScan = { url ->
                            performScan(url)
                        },
                        onConfigureBackendUrl = { newUrl ->
                            updateBackendUrl(newUrl)
                        },
                        onContinueToBrowser = { targetUri, confirmationGranted ->
                            handleContinueToBrowser(targetUri, confirmationGranted)
                        },
                        onDismiss = {
                            activeScanJob?.cancel()
                            finish()
                        },
                        modifier = Modifier.padding(innerPadding)
                    )

                    // Display browser picker dialog if multiple external browsers exist and none is default
                    browserChoiceDialogData?.let { (browsers, uri, confirmationGranted) ->
                        BrowserSelectionDialog(
                            browsers = browsers,
                            onSelectBrowser = { selectedBrowser ->
                                browserChoiceDialogData = null
                                val activeUrl = (linkInspectionState as? LinkInspectionState.Intercepted)?.rawUrl
                                val gateResult = BrowserLaunchGate.authorize(
                                    scanUiState = scanUiState,
                                    expectedUrl = activeUrl,
                                    requestedUrl = uri.toString(),
                                    confirmationGranted = confirmationGranted
                                )
                                if (!gateResult.allowed) {
                                    Toast.makeText(this, gateResult.reason, Toast.LENGTH_LONG).show()
                                    return@BrowserSelectionDialog
                                }
                                val success = BrowserLauncher.launchBrowser(this, uri, selectedBrowser.packageName)
                                if (success) {
                                    finish()
                                } else {
                                    Toast.makeText(
                                        this,
                                        "Could not open ${selectedBrowser.label}",
                                        Toast.LENGTH_SHORT
                                    ).show()
                                }
                            },
                            onDismiss = {
                                browserChoiceDialogData = null
                            }
                        )
                    }
                }
            }
        }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        processIncomingIntent(intent)
    }

    private fun processIncomingIntent(incomingIntent: Intent) {
        activeScanJob?.cancel()
        browserChoiceDialogData = null
        scanUiState = ScanUiState.Idle
        currentScanSessionId = scanSessionGuard.invalidate(null)
        val parsedState = LinkValidator.parseIntent(incomingIntent)
        linkInspectionState = parsedState
        if (parsedState is LinkInspectionState.Intercepted) {
            performScan(parsedState.rawUrl)
        }
    }

    private fun performScan(url: String) {
        val activeUrl = (linkInspectionState as? LinkInspectionState.Intercepted)?.rawUrl
        if (activeUrl != url) {
            return
        }
        activeScanJob?.cancel()
        browserChoiceDialogData = null
        val requestId = scanSessionGuard.startRequest(url)
        currentScanSessionId = requestId
        scanUiState = ScanUiState.Loading
        activeScanJob = lifecycleScope.launch {
            val result = scanRepository.submitScan(url)
            if (!isActive || !scanSessionGuard.shouldApplyResult(requestId, url)) {
                return@launch
            }
            val currentIntercepted = (linkInspectionState as? LinkInspectionState.Intercepted)?.rawUrl
            if (currentIntercepted != url) {
                return@launch
            }
            when (result) {
                is NetworkResult.Success -> {
                    scanUiState = ScanUiState.Success(result.data)
                }
                is NetworkResult.Error -> {
                    scanUiState = ScanUiState.Error(result.message, result.statusCode)
                }
                is NetworkResult.NetworkFailure -> {
                    scanUiState = ScanUiState.Error(result.message)
                }
            }
        }
    }

    private fun updateBackendUrl(newUrl: String) {
        if (!BackendConfig.isBackendOverrideAllowed()) {
            return
        }
        BackendConfig.setBaseUrl(this, newUrl)
        backendUrl = BackendConfig.getBaseUrl(this)
        Toast.makeText(this, "Backend URL set to $backendUrl", Toast.LENGTH_SHORT).show()
    }

    private fun handleContinueToBrowser(targetUri: Uri, confirmationGranted: Boolean) {
        val currentInterceptedUrl = (linkInspectionState as? LinkInspectionState.Intercepted)?.rawUrl
        val gateResult = BrowserLaunchGate.authorize(
            scanUiState = scanUiState,
            expectedUrl = currentInterceptedUrl,
            requestedUrl = targetUri.toString(),
            confirmationGranted = confirmationGranted
        )
        if (!gateResult.allowed) {
            Toast.makeText(this, gateResult.reason, Toast.LENGTH_LONG).show()
            return
        }

        when (val result = BrowserLauncher.openInExternalBrowser(this, targetUri)) {
            is BrowserLaunchResult.Success -> {
                // Link successfully opened in external browser. Close LINKVYUH.
                finish()
            }
            is BrowserLaunchResult.ChooseBrowser -> {
                // Multiple browsers found without a single default; let user select
                browserChoiceDialogData = Triple(result.browsers, result.uri, confirmationGranted)
            }
            is BrowserLaunchResult.Error -> {
                // Keep the LINKVYUH inspection screen open. Do NOT silently finish or drop back.
                Toast.makeText(this, result.message, Toast.LENGTH_LONG).show()
            }
        }
    }
}

@Composable
fun BrowserSelectionDialog(
    browsers: List<BrowserApp>,
    onSelectBrowser: (BrowserApp) -> Unit,
    onDismiss: () -> Unit
) {
    AlertDialog(
        onDismissRequest = onDismiss,
        containerColor = NavySurface,
        title = {
            Text(text = "Open with browser", color = TextPrimary, fontSize = 18.sp)
        },
        text = {
            Column(modifier = Modifier.fillMaxWidth()) {
                Text(
                    text = "Select an external browser to navigate to this link:",
                    color = TextSecondary,
                    fontSize = 14.sp
                )
                Spacer(modifier = Modifier.height(14.dp))
                browsers.forEach { browser ->
                    Button(
                        onClick = { onSelectBrowser(browser) },
                        colors = ButtonDefaults.buttonColors(containerColor = BlueAction),
                        shape = RoundedCornerShape(8.dp),
                        modifier = Modifier
                            .fillMaxWidth()
                            .padding(vertical = 4.dp)
                    ) {
                        Text(text = browser.label, color = TextPrimary, fontSize = 15.sp)
                    }
                }
            }
        },
        confirmButton = {},
        dismissButton = {
            TextButton(onClick = onDismiss) {
                Text("Cancel", color = TextSecondary)
            }
        }
    )
}
