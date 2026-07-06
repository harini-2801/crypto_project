// State Management
const state = {
    encKey: "",
    idxKey: "",
    isIndexed: false,
    rawDocuments: [],
    clientPlaintextDocs: {}, // doc_id -> {title, description, class_name, full_text}
    serverEncryptedDocs: {}, // doc_id -> JSON string: {ciphertext, class_name, title}
    serverSecureIndex: {},   // token -> [doc_id]
    currentPerspective: "client", // "client" or "server"
    activeTab: "panel-dashboard",
    
    // File upload staging
    stagedFileContent: "",
    stagedFileName: "",
    stagedFileSizeStr: "",
    
    // Custom CSV staging
    stagedCSVContent: "",
    stagedCSVFileName: "",
    stagedCSVHeaders: [],
    stagedCSVRows: []
};

// DOM Elements
const elements = {
    // Navigation
    tabs: document.querySelectorAll(".nav-tab"),
    panels: document.querySelectorAll(".tab-panel"),
    navSearchBtn: document.getElementById("nav-search-btn"),
    
    // Dashboard Tab
    dashStatDocs: document.getElementById("dash-stat-docs"),
    dashStatTokens: document.getElementById("dash-stat-tokens"),
    dashStatDecoys: document.getElementById("dash-stat-decoys"),
    dashActivityLog: document.getElementById("dash-activity-log"),
    btnDashQuickstart: document.getElementById("btn-dash-quickstart"),
    
    // Vault Storage Tab (Split View)
    btnViewClient: document.getElementById("btn-view-client"),
    btnViewServer: document.getElementById("btn-view-server"),
    vaultTableBody: document.getElementById("vault-table-body"),
    thVaultContent: document.getElementById("th-vault-content"),
    valVaultCount: document.getElementById("val-vault-count"),
    btnVaultSetupShortcut: document.getElementById("btn-vault-setup-shortcut"),
    
    // Text Upload Form
    uploadDocTitle: document.getElementById("upload-doc-title"),
    uploadDocCategory: document.getElementById("upload-doc-category"),
    uploadDocContent: document.getElementById("upload-doc-content"),
    btnUploadText: document.getElementById("btn-upload-text"),
    
    // File Upload Zone
    uploadDropZone: document.getElementById("upload-drop-zone"),
    uploadFilePicker: document.getElementById("upload-file-picker"),
    uploadFilePreview: document.getElementById("upload-file-preview"),
    previewFileName: document.getElementById("preview-file-name"),
    previewFileSize: document.getElementById("preview-file-size"),
    btnCancelFile: document.getElementById("btn-cancel-file"),
    btnUploadFileGo: document.getElementById("btn-upload-file-go"),
    
    // Search tab
    searchVaultQuery: document.getElementById("search-vault-query"),
    btnRunVaultSearch: document.getElementById("btn-run-vault-search"),
    searchChipContainer: document.getElementById("search-chip-container"),
    searchPipelineBlock: document.getElementById("search-pipeline-block"),
    searchResultsBlock: document.getElementById("search-results-block"),
    searchResultsList: document.getElementById("search-results-list"),
    valResultsFound: document.getElementById("val-results-found"),
    
    // Pipeline Steps
    nodeS1: document.getElementById("node-s1"),
    nodeS2: document.getElementById("node-s2"),
    nodeS3: document.getElementById("node-s3"),
    nodeS4: document.getElementById("node-s4"),
    arrow1: document.getElementById("arrow-1"),
    arrow2: document.getElementById("arrow-2"),
    arrow3: document.getElementById("arrow-3"),
    
    // Pipeline Outputs
    nodeS1Out: document.getElementById("node-s1-out"),
    nodeS2Out: document.getElementById("node-s2-out"),
    nodeS3Out: document.getElementById("node-s3-out"),
    nodeS4Out: document.getElementById("node-s4-out"),
    
    // Setup tab
    setupEncKey: document.getElementById("setup-enc-key"),
    setupIdxKey: document.getElementById("setup-idx-key"),
    btnSetupGenKeys: document.getElementById("btn-setup-gen-keys"),
    setupDocsLimit: document.getElementById("setup-docs-limit"),
    valSetupDocs: document.getElementById("val-setup-docs"),
    btnSetupIndex: document.getElementById("btn-setup-index"),
    btnSetupReset: document.getElementById("btn-setup-reset"),
    btnSetupShortcutGo: document.getElementById("btn-setup-shortcut-go"),
    
    // Setup Progress
    setupProgressBlock: document.getElementById("setup-progress-block"),
    setupProgressStatus: document.getElementById("setup-progress-status"),
    setupProgressPercent: document.getElementById("setup-progress-percent"),
    setupProgressFill: document.getElementById("setup-progress-fill"),
    
    // Ingestion Toggle and Sections
    btnIngestDemo: document.getElementById("btn-ingest-demo"),
    btnIngestCsv: document.getElementById("btn-ingest-csv"),
    setupDemoSection: document.getElementById("setup-demo-section"),
    setupCsvSection: document.getElementById("setup-csv-section"),
    
    // Custom CSV elements
    setupCsvDropZone: document.getElementById("setup-csv-drop-zone"),
    setupCsvPicker: document.getElementById("setup-csv-picker"),
    setupCsvPreview: document.getElementById("setup-csv-preview"),
    csvPreviewName: document.getElementById("csv-preview-name"),
    csvPreviewSize: document.getElementById("csv-preview-size"),
    btnCsvCancel: document.getElementById("btn-csv-cancel"),
    csvMappingBox: document.getElementById("csv-mapping-box"),
    mapIdCol: document.getElementById("map-id-col"),
    mapContentCol: document.getElementById("map-content-col"),
    mapCategoryCol: document.getElementById("map-category-col"),
    btnSetupUploadCsv: document.getElementById("btn-setup-upload-csv")
};

// Cryptographic Engines
class SimpleEncryption {
    constructor(key) {
        this.key = key;
    }
    xorTransform(text) {
        const output = [];
        for (let i = 0; i < text.length; i++) {
            const tChar = text.charCodeAt(i);
            const kChar = this.key.charCodeAt(i % this.key.length);
            output.push(String.fromCharCode(tChar ^ kChar));
        }
        return output.join('');
    }
    encrypt(plaintext) {
        const r1 = this.xorTransform(plaintext);
        const r2 = this.xorTransform(r1.split('').reverse().join(''));
        const r3 = this.xorTransform(r2);
        return r3;
    }
    decrypt(ciphertext) {
        const r1 = this.xorTransform(ciphertext);
        const r2 = this.xorTransform(r1.split('').reverse().join(''));
        const r3 = this.xorTransform(r2);
        return r3;
    }
}

class CustomHMAC {
    constructor(key) {
        this.key = key;
    }
    generateToken(message) {
        const combined = this.key + message;
        return CryptoJS.SHA256(combined).toString(CryptoJS.enc.Hex);
    }
}

class TextProcessor {
    cleanText(text) {
        return text.toLowerCase().replace(/[^a-z0-9\s]/g, '');
    }
    extractKeywords(text) {
        const cleaned = this.cleanText(text);
        const words = cleaned.split(/\s+/);
        const keywords = [];
        for (const word of words) {
            if (word.length > 2) {
                keywords.push(word);
            }
        }
        return keywords;
    }
}

// Helpers
function generateRandomKey(length = 32) {
    const characters = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
    let result = '';
    for (let i = 0; i < length; i++) {
        result += characters.charAt(Math.floor(Math.random() * characters.length));
    }
    return result;
}

function stringToHex(str) {
    let hex = '';
    for (let i = 0; i < str.length; i++) {
        let code = str.charCodeAt(i).toString(16);
        hex += (code.length === 1 ? '0' : '') + code;
    }
    return hex.slice(0, 120) + (hex.length > 120 ? '...' : '');
}

// Live Dashboard Logger
function addLog(msg, type = "system") {
    const now = new Date();
    const timeStr = now.toTimeString().split(" ")[0];
    
    const logItem = document.createElement("div");
    logItem.className = `log-item ${type}`;
    logItem.innerHTML = `
        <span class="log-time">${timeStr}</span>
        <span class="log-msg">${msg}</span>
    `;
    
    elements.dashActivityLog.appendChild(logItem);
    elements.dashActivityLog.scrollTop = elements.dashActivityLog.scrollHeight;
    
    // Prune logs if too many
    if (elements.dashActivityLog.children.length > 30) {
        elements.dashActivityLog.removeChild(elements.dashActivityLog.firstChild);
    }
}

// Initial Launch & Status Check
document.addEventListener("DOMContentLoaded", () => {
    lucide.createIcons();
    initTabNavigation();
    initPerspectiveToggle();
    initSetupHandlers();
    initSearchHandlers();
    initUploadHandlers();
    checkServerStatus();
    addLog("System initialized. Awaiting cryptographic parameters.", "system");
});

// Tab Navigation
function initTabNavigation() {
    elements.tabs.forEach(tab => {
        tab.addEventListener("click", () => {
            elements.tabs.forEach(t => t.classList.remove("active"));
            elements.panels.forEach(p => p.classList.remove("active"));
            
            tab.classList.add("active");
            const targetPanelId = tab.getAttribute("data-target");
            document.getElementById(targetPanelId).classList.add("active");
            
            state.activeTab = targetPanelId;
        });
    });
}

// Switching Vault Perspectives (Client Decrypted vs Server Encrypted)
function initPerspectiveToggle() {
    elements.btnViewClient.addEventListener("click", () => {
        state.currentPerspective = "client";
        elements.btnViewClient.classList.add("active");
        elements.btnViewServer.classList.remove("active");
        elements.thVaultContent.textContent = "Document Content";
        renderVaultTable();
    });
    
    elements.btnViewServer.addEventListener("click", () => {
        state.currentPerspective = "server";
        elements.btnViewServer.classList.add("active");
        elements.btnViewClient.classList.remove("active");
        elements.thVaultContent.textContent = "Scrambled Ciphertext (Server database view)";
        renderVaultTable();
    });
    
    // Shortcuts
    elements.btnVaultSetupShortcut.addEventListener("click", () => {
        runAutoSetup();
    });
    elements.btnDashQuickstart.addEventListener("click", () => {
        runAutoSetup();
    });
}

// Local Decryption Reconstructor Loop
function reconstructPlaintextVault() {
    if (!state.encKey) {
        state.clientPlaintextDocs = {};
        renderVaultTable();
        return;
    }
    
    const encEngine = new SimpleEncryption(state.encKey);
    state.clientPlaintextDocs = {};
    
    Object.keys(state.serverEncryptedDocs).forEach(id => {
        const payloadStr = state.serverEncryptedDocs[id];
        
        try {
            // Check if stored payload is packaged JSON metadata
            if (payloadStr.startsWith("{") && payloadStr.endsWith("}")) {
                const parsed = JSON.parse(payloadStr);
                const decryptedContent = encEngine.decrypt(parsed.ciphertext);
                
                state.clientPlaintextDocs[id] = {
                    title: parsed.title,
                    description: decryptedContent,
                    class_name: parsed.class_name,
                    full_text: `${parsed.title} ${decryptedContent}`
                };
            } else {
                // Legacy raw ciphertext fallback
                const decryptedContent = encEngine.decrypt(payloadStr);
                state.clientPlaintextDocs[id] = {
                    title: `Document #${id}`,
                    description: decryptedContent,
                    class_name: "World",
                    full_text: decryptedContent
                };
            }
        } catch (e) {
            console.error(`Error decrypting document ID ${id}:`, e);
            state.clientPlaintextDocs[id] = {
                title: "Decryption Failed",
                description: "Check encryption key parameters.",
                class_name: "Unknown",
                full_text: "Decryption error"
            };
        }
    });
    
    renderVaultTable();
}

// Render Table
function renderVaultTable() {
    const docIds = Object.keys(state.clientPlaintextDocs);
    elements.valVaultCount.textContent = `${docIds.length} files`;
    elements.dashStatDocs.textContent = docIds.length;
    
    if (docIds.length === 0) {
        elements.vaultTableBody.innerHTML = `
            <tr>
                <td colspan="3" class="table-empty-state">
                    <i data-lucide="folder-open"></i>
                    <p>No documents uploaded yet.</p>
                    <span class="sub-empty">Use the **Upload Document Center** on the left or go to **Security Setup** to get started.</span>
                </td>
            </tr>
        `;
        lucide.createIcons();
        return;
    }
    
    let html = "";
    docIds.forEach(id => {
        const plainDoc = state.clientPlaintextDocs[id];
        const rawServerPayload = state.serverEncryptedDocs[id] || "";
        
        if (state.currentPerspective === "client") {
            html += `
                <tr>
                    <td>${id}</td>
                    <td><span class="badge-category">${plainDoc.class_name}</span></td>
                    <td><strong>${plainDoc.title}</strong> — ${plainDoc.description}</td>
                </tr>
            `;
        } else {
            // Render Server Encrypted View (scrambled JSON or ciphertext)
            let scrambledPreview = "";
            try {
                if (rawServerPayload.startsWith("{")) {
                    const parsed = JSON.parse(rawServerPayload);
                    scrambledPreview = `{"ciphertext": "${stringToHex(parsed.ciphertext)}", "class_name": "${parsed.class_name}", "title": "${parsed.title}"}`;
                } else {
                    scrambledPreview = stringToHex(rawServerPayload);
                }
            } catch (err) {
                scrambledPreview = stringToHex(rawServerPayload);
            }
            
            html += `
                <tr>
                    <td>${id}</td>
                    <td><span class="badge-category" style="background:#cbd5e1; color:#334155;">Encrypted</span></td>
                    <td class="ciphertext-cell">${scrambledPreview}</td>
                </tr>
            `;
        }
    });
    
    elements.vaultTableBody.innerHTML = html;
}

// Setup handlers
function initSetupHandlers() {
    elements.setupDocsLimit.addEventListener("input", (e) => {
        elements.valSetupDocs.textContent = `${e.target.value} articles`;
    });
    
    elements.btnSetupGenKeys.addEventListener("click", () => {
        state.encKey = generateRandomKey(32);
        state.idxKey = generateRandomKey(32);
        
        elements.setupEncKey.value = state.encKey;
        elements.setupIdxKey.value = state.idxKey;
        
        elements.btnUploadText.removeAttribute("disabled");
        addLog("Security keys generated locally. Encryption activated.", "system");
        
        reconstructPlaintextVault();
    });
    
    const syncKeys = () => {
        state.encKey = elements.setupEncKey.value.trim();
        state.idxKey = elements.setupIdxKey.value.trim();
        
        if (state.encKey.length >= 8 && state.idxKey.length >= 8) {
            elements.btnUploadText.removeAttribute("disabled");
        } else {
            elements.btnUploadText.setAttribute("disabled", "true");
        }
        reconstructPlaintextVault();
    };
    elements.setupEncKey.addEventListener("input", syncKeys);
    elements.setupIdxKey.addEventListener("input", syncKeys);
    
    elements.btnSetupIndex.addEventListener("click", () => {
        runIndexing(parseInt(elements.setupDocsLimit.value));
    });
    
    elements.btnSetupReset.addEventListener("click", resetVaultSystem);
    elements.btnSetupShortcutGo.addEventListener("click", runAutoSetup);
    
    // Wire custom CSV setup handlers
    initCSVSetupHandlers();
}

// Fetch server status on boot
async function checkServerStatus() {
    try {
        const response = await fetch("/api/status");
        const status = await response.json();
        
        if (status.server_stored_docs > 0) {
            state.isIndexed = true;
            elements.dashStatDocs.textContent = status.server_stored_docs;
            elements.dashStatTokens.textContent = status.server_stored_tokens;
            
            state.encKey = "loaded_vault_session_key_enc_32";
            state.idxKey = "loaded_vault_session_key_idx_32";
            elements.setupEncKey.value = state.encKey;
            elements.setupIdxKey.value = state.idxKey;
            elements.btnUploadText.removeAttribute("disabled");
            
            elements.searchVaultQuery.removeAttribute("disabled");
            elements.btnRunVaultSearch.removeAttribute("disabled");
            
            addLog(`Existing server database identified containing ${status.server_stored_docs} files.`, "system");
            pullDatabasePreviewFromServer();
        }
    } catch (e) {
        console.error("Error loading server status:", e);
    }
}

async function pullDatabasePreviewFromServer() {
    try {
        const response = await fetch("/api/server-data");
        const data = await response.json();
        
        state.serverEncryptedDocs = data.encrypted_documents_preview;
        state.serverSecureIndex = data.secure_index_preview;
        
        reconstructPlaintextVault();
    } catch (e) {
        console.error("Error fetching server preview data:", e);
    }
}

// One-Click Setup Script
async function runAutoSetup() {
    elements.btnSetupShortcutGo.disabled = true;
    elements.btnDashQuickstart.disabled = true;
    
    state.encKey = generateRandomKey(32);
    state.idxKey = generateRandomKey(32);
    elements.setupEncKey.value = state.encKey;
    elements.setupIdxKey.value = state.idxKey;
    elements.btnUploadText.removeAttribute("disabled");
    
    addLog("Executing shortcut auto-setup.", "system");
    
    // Navigate to setup panel to showcase progress bar
    elements.tabs.forEach(t => {
        if (t.getAttribute("data-target") === "panel-setup") {
            t.click();
        }
    });
    
    await new Promise(r => setTimeout(r, 400));
    await runIndexing(500);
    
    elements.btnSetupShortcutGo.disabled = false;
    elements.btnDashQuickstart.disabled = false;
}

// Indexing procedure
async function runIndexing(docLimit) {
    if (!state.encKey || !state.idxKey) {
        alert("Please generate or input cryptographic keys first in the Security Setup fields.");
        return;
    }
    
    elements.btnSetupIndex.disabled = true;
    elements.setupProgressBlock.classList.remove("hidden");
    addLog(`Initiating bulk encryption for ${docLimit} articles.`, "system");
    
    try {
        updateProgress("Loading articles from server...", 15, "15%");
        const response = await fetch(`/api/raw-documents?limit=${docLimit}`);
        const documents = await response.json();
        state.rawDocuments = documents;
        
        updateProgress("Setting up client ciphers...", 35, "35%");
        const encEngine = new SimpleEncryption(state.encKey);
        const hmacEngine = new CustomHMAC(state.idxKey);
        const processor = new TextProcessor();
        
        const encryptedDocs = {};
        const secureIndex = {};
        
        updateProgress("Encrypting and indexing articles...", 50, "50%");
        
        const batchSize = 100;
        for (let i = 0; i < documents.length; i += batchSize) {
            const chunk = documents.slice(i, i + batchSize);
            
            chunk.forEach(doc => {
                const docContent = `${doc.title} ${doc.description}`;
                
                // Locally encrypt description content
                const cipherText = encEngine.encrypt(docContent);
                
                // Package with category metadata and title
                encryptedDocs[doc.id] = JSON.stringify({
                    ciphertext: cipherText,
                    class_name: doc.class_name,
                    title: doc.title
                });
                
                // Secure Index hashing
                const keywords = processor.extractKeywords(docContent);
                const uniqueKeywords = [...new Set(keywords)];
                
                uniqueKeywords.forEach(word => {
                    const token = hmacEngine.generateToken(word);
                    if (!secureIndex[token]) {
                        secureIndex[token] = [];
                    }
                    secureIndex[token].push(doc.id);
                });
            });
            
            const progressVal = 50 + Math.floor((i / documents.length) * 35);
            updateProgress("Encrypting and indexing articles...", progressVal, `${progressVal}%`);
            await new Promise(r => setTimeout(r, 10));
        }
        
        updateProgress("Uploading encrypted database & index to server...", 90, "90%");
        const uploadResponse = await fetch("/api/upload-encrypted", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                encrypted_documents: encryptedDocs,
                secure_index: secureIndex
            })
        });
        
        const uploadResult = await uploadResponse.json();
        
        if (uploadResult.success) {
            updateProgress("Completed successfully!", 100, "100%");
            state.isIndexed = true;
            state.serverEncryptedDocs = encryptedDocs;
            state.serverSecureIndex = secureIndex;
            
            elements.dashStatDocs.textContent = uploadResult.stored_docs;
            elements.dashStatTokens.textContent = uploadResult.stored_tokens;
            
            addLog(`XOR encryption and HMAC indexing completed for ${docLimit} files. Syncing database previews.`, "upload");
            
            reconstructPlaintextVault();
            
            // Enable search vault input
            elements.searchVaultQuery.removeAttribute("disabled");
            elements.btnRunVaultSearch.removeAttribute("disabled");
            
            await new Promise(r => setTimeout(r, 1200));
            elements.setupProgressBlock.classList.add("hidden");
            
            // Redirect to Storage Explorer
            elements.tabs.forEach(t => {
                if (t.getAttribute("data-target") === "panel-vault") {
                    t.click();
                }
            });
        } else {
            alert("Indexing upload failed: " + uploadResult.message);
        }
        
    } catch (e) {
        console.error("Indexation failed:", e);
        alert("Indexation failed: " + e.toString());
    } finally {
        elements.btnSetupIndex.disabled = false;
    }
}

function updateProgress(status, percent, styleVal) {
    elements.setupProgressStatus.textContent = status;
    elements.setupProgressPercent.textContent = percent;
    elements.setupProgressFill.style.width = styleVal;
}

// Reset Sandbox
async function resetVaultSystem() {
    if (!confirm("Are you sure you want to clear the server database and clear your keys?")) {
        return;
    }
    
    try {
        const response = await fetch("/api/reset", { method: "POST" });
        const result = await response.json();
        
        if (result.success) {
            state.encKey = "";
            state.idxKey = "";
            state.isIndexed = false;
            state.clientPlaintextDocs = {};
            state.serverEncryptedDocs = {};
            state.serverSecureIndex = {};
            
            elements.setupEncKey.value = "";
            elements.setupIdxKey.value = "";
            elements.searchVaultQuery.value = "";
            elements.searchVaultQuery.setAttribute("disabled", "true");
            elements.btnRunVaultSearch.setAttribute("disabled", "true");
            
            elements.dashStatDocs.textContent = "0";
            elements.dashStatTokens.textContent = "0";
            
            elements.searchPipelineBlock.classList.add("hidden");
            elements.searchResultsBlock.classList.add("hidden");
            
            addLog("Server database cleared and encryption keys reset.", "reset");
            
            reconstructPlaintextVault();
            alert("Database reset successfully.");
        }
    } catch (e) {
        console.error("Reset failed:", e);
    }
}

// Document Upload Handlers
function initUploadHandlers() {
    // Enable/Disable Form upload based on keys presence
    const checkFormUploadState = () => {
        const title = elements.uploadDocTitle.value.trim();
        const content = elements.uploadDocContent.value.trim();
        const hasKeys = state.encKey && state.idxKey;
        
        if (title && content && hasKeys) {
            elements.btnUploadText.removeAttribute("disabled");
        } else {
            elements.btnUploadText.setAttribute("disabled", "true");
        }
    };
    elements.uploadDocTitle.addEventListener("input", checkFormUploadState);
    elements.uploadDocContent.addEventListener("input", checkFormUploadState);
    
    // Template Autofill Handlers
    document.getElementById("btn-tpl-finance").addEventListener("click", () => {
        elements.uploadDocTitle.value = "Q4 Corporate Financial Statement";
        elements.uploadDocCategory.value = "Business";
        elements.uploadDocContent.value = "Quarterly revenue for Project Orion reached 12.4 million dollars. Operating profit margins remained solid at 24 percent. CFO John approved this report for audit.";
        checkFormUploadState();
    });
    
    document.getElementById("btn-tpl-tech").addEventListener("click", () => {
        elements.uploadDocTitle.value = "Production Server Access Incident Log";
        elements.uploadDocCategory.value = "Sci/Tech";
        elements.uploadDocContent.value = "Root admin user login detected from IP 192.168.1.152. Running database migrations on cluster delta. All system security protocols successfully verified.";
        checkFormUploadState();
    });
    
    document.getElementById("btn-tpl-sports").addEventListener("click", () => {
        elements.uploadDocTitle.value = "Championship Football Match Summary";
        elements.uploadDocCategory.value = "Sports";
        elements.uploadDocContent.value = "United team scored three goals in the second half. Forward Messi won the championship match in extra time against City FC before a record crowd.";
        checkFormUploadState();
    });

    // Encrypt & Upload Text Form
    elements.btnUploadText.addEventListener("click", uploadTextDocument);
    
    // File Picker Trigger
    elements.uploadDropZone.addEventListener("click", () => {
        elements.uploadFilePicker.click();
    });
    
    // File Select Change
    elements.uploadFilePicker.addEventListener("change", (e) => {
        handleStagedFile(e.target.files[0]);
    });
    
    // Drag-and-Drop Handlers
    elements.uploadDropZone.addEventListener("dragover", (e) => {
        e.preventDefault();
        elements.uploadDropZone.classList.add("drop-zone-active");
    });
    
    elements.uploadDropZone.addEventListener("dragleave", () => {
        elements.uploadDropZone.classList.remove("drop-zone-active");
    });
    
    elements.uploadDropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        elements.uploadDropZone.classList.remove("drop-zone-active");
        handleStagedFile(e.dataTransfer.files[0]);
    });
    
    // Cancel staged file
    elements.btnCancelFile.addEventListener("click", (e) => {
        e.stopPropagation();
        cancelStagedFile();
    });
    
    // Upload Staged File
    elements.btnUploadFileGo.addEventListener("click", uploadStagedFile);
}

// Handle staging of a loaded text file
function handleStagedFile(file) {
    if (!file) return;
    
    if (file.type !== "text/plain" && !file.name.endsWith(".txt")) {
        alert("Only plain `.txt` files are supported for cryptographic ingestion.");
        return;
    }
    
    const sizeKb = (file.size / 1024).toFixed(1);
    state.stagedFileName = file.name;
    state.stagedFileSizeStr = `${sizeKb} KB`;
    
    const reader = new FileReader();
    reader.onload = function(e) {
        state.stagedFileContent = e.target.result;
        
        // Show Preview DOM
        elements.previewFileName.textContent = state.stagedFileName;
        elements.previewFileSize.textContent = state.stagedFileSizeStr;
        
        elements.uploadDropZone.classList.add("hidden");
        elements.uploadFilePreview.classList.remove("hidden");
        
        if (state.encKey && state.idxKey) {
            elements.btnUploadFileGo.classList.remove("hidden");
        } else {
            addLog("Keys missing. Configure keys in Setup to upload staged file.", "system");
        }
    };
    reader.readAsText(file);
}

function cancelStagedFile() {
    state.stagedFileContent = "";
    state.stagedFileName = "";
    state.stagedFileSizeStr = "";
    
    elements.uploadFilePreview.classList.add("hidden");
    elements.uploadDropZone.classList.remove("hidden");
    elements.btnUploadFileGo.classList.add("hidden");
    elements.uploadFilePicker.value = "";
}

// Encrypt & Upload Single Text Form Document
async function uploadTextDocument() {
    const title = elements.uploadDocTitle.value.trim();
    const content = elements.uploadDocContent.value.trim();
    const category = elements.uploadDocCategory.value;
    
    if (!title || !content) return;
    
    await executeSingleUpload(title, content, category);
    
    // Reset Form
    elements.uploadDocTitle.value = "";
    elements.uploadDocContent.value = "";
    elements.btnUploadText.setAttribute("disabled", "true");
}

// Encrypt & Upload Staged Text File
async function uploadStagedFile() {
    if (!state.stagedFileContent) return;
    
    const title = state.stagedFileName.replace(".txt", "");
    const content = state.stagedFileContent;
    const category = "Business"; // Default file uploads to Business category
    
    await executeSingleUpload(title, content, category);
    
    cancelStagedFile();
}

// Cryptographic encryption + index uploading for a single document
async function executeSingleUpload(title, content, category) {
    if (!state.encKey || !state.idxKey) {
        alert("Please generate security keys in Security Setup before uploading documents.");
        return;
    }
    
    const encEngine = new SimpleEncryption(state.encKey);
    const hmacEngine = new CustomHMAC(state.idxKey);
    const processor = new TextProcessor();
    
    // 1. Calculate next doc ID
    const activeDocIds = Object.keys(state.serverEncryptedDocs).map(Number);
    let nextId = 0;
    if (activeDocIds.length > 0) {
        nextId = Math.max(...activeDocIds) + 1;
    }
    
    addLog(`Encrypting custom document "${title}" locally.`, "system");
    
    // 2. Client-side XOR encryption
    const docText = `${title} ${content}`;
    const ciphertext = encEngine.encrypt(docText);
    
    // Package JSON metadata
    const securePayloadString = JSON.stringify({
        ciphertext: ciphertext,
        class_name: category,
        title: title
    });
    
    // 3. Keyword index token generation
    const keywords = processor.extractKeywords(docText);
    const uniqueKeywords = [...new Set(keywords)];
    const tokensList = [];
    
    uniqueKeywords.forEach(word => {
        const tokenHash = hmacEngine.generateToken(word);
        tokensList.push(tokenHash);
    });
    
    try {
        // 4. POST to Flask backend
        const response = await fetch("/api/upload-single", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                id: nextId,
                ciphertext: securePayloadString,
                tokens: tokensList
            })
        });
        
        const result = await response.json();
        
        if (result.success) {
            addLog(`Custom document "${title}" securely uploaded. ID: ${nextId}.`, "upload");
            
            // Sync states
            state.serverEncryptedDocs[nextId] = securePayloadString;
            tokensList.forEach(token => {
                if (!state.serverSecureIndex[token]) {
                    state.serverSecureIndex[token] = [];
                }
                if (!state.serverSecureIndex[token].includes(nextId)) {
                    state.serverSecureIndex[token].push(nextId);
                }
            });
            
            // Re-decrypt database view
            reconstructPlaintextVault();
            
            // Enable search vault inputs if first file
            elements.searchVaultQuery.removeAttribute("disabled");
            elements.btnRunVaultSearch.removeAttribute("disabled");
            
            // Refresh stats
            elements.dashStatDocs.textContent = result.stored_docs;
            elements.dashStatTokens.textContent = result.stored_tokens;
            
            alert(`Document "${title}" encrypted and secured successfully!`);
        } else {
            alert("Upload failed: " + result.message);
        }
    } catch (err) {
        console.error("Single document upload error:", err);
        alert("Upload error: " + err.toString());
    }
}

// Search actions
function initSearchHandlers() {
    elements.btnRunVaultSearch.addEventListener("click", runSearchQuery);
    
    // Bind suggested chips
    const chips = elements.searchChipContainer.querySelectorAll(".chip-btn");
    chips.forEach(chip => {
        chip.removeAttribute("disabled");
        chip.addEventListener("click", () => {
            elements.searchVaultQuery.value = chip.textContent;
            runSearchQuery();
        });
    });
}

// Run secure search query
async function runSearchQuery() {
    const query = elements.searchVaultQuery.value.trim().toLowerCase();
    if (!query) {
        alert("Please enter a keyword.");
        return;
    }
    
    // Disable inputs
    elements.searchVaultQuery.disabled = true;
    elements.btnRunVaultSearch.disabled = true;
    elements.searchResultsBlock.classList.add("hidden");
    elements.searchPipelineBlock.classList.remove("hidden");
    
    resetPipelineUI();
    
    try {
        const hmacEngine = new CustomHMAC(state.idxKey);
        const encEngine = new SimpleEncryption(state.encKey);
        
        // --- STEP 1: OBFUSCATION (DECOYS) ---
        elements.nodeS1.classList.add("active");
        
        const queries = generateShuffledQueries(query, 3);
        elements.nodeS1Out.textContent = `[${queries.map(q => `"${q}"`).join(", ")}]`;
        
        addLog(`Initiated private search for "${query}". Obfuscating with decoys: [${queries.filter(q => q !== query).join(", ")}]`, "search");
        
        await sleep(1000);
        elements.arrow1.classList.add("active-arrow");
        await sleep(500);
        
        // --- STEP 2: TOKENIZATION (TRAPDOORS) ---
        elements.nodeS2.classList.add("active");
        
        const trapdoors = [];
        const trace = [];
        queries.forEach(q => {
            const token = hmacEngine.generateToken(q);
            trapdoors.push(token);
            trace.push({ keyword: q, hash: token });
        });
        
        let tHtml = "";
        trace.forEach(item => {
            const isReal = item.keyword === query;
            tHtml += `
                <div class="viz-log-row ${isReal ? 'highlight' : 'decoy'}">
                    <span>w: "${item.keyword}"</span>
                    <span>H: ${item.hash.slice(0, 16)}...</span>
                </div>
            `;
        });
        elements.nodeS2Out.innerHTML = tHtml;
        
        await sleep(1200);
        elements.arrow2.classList.add("active-arrow");
        await sleep(500);
        
        // --- STEP 3: SERVER LOOKUP ---
        elements.nodeS3.classList.add("active");
        elements.nodeS3Out.innerHTML = `<span>Searching Server secure index...</span>`;
        
        const response = await fetch("/api/search", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({ trapdoors: trapdoors })
        });
        const result = await response.json();
        
        let sHtml = "";
        result.search_trace.forEach(item => {
            const tr = trace.find(x => x.hash === item.trapdoor);
            const word = tr ? tr.keyword : "unknown";
            const isReal = word === query;
            
            sHtml += `
                <div class="viz-log-row ${isReal ? 'highlight' : 'decoy'}">
                    <span>Token: ${item.trapdoor.slice(0, 10)}...</span>
                    <span>${item.match_found ? `Match (${item.matched_count} files)` : 'No Match'}</span>
                </div>
            `;
        });
        elements.nodeS3Out.innerHTML = sHtml;
        
        await sleep(1200);
        elements.arrow3.classList.add("active-arrow");
        await sleep(500);
        
        // --- STEP 4: DECRYPTION & LOCAL FILTER ---
        elements.nodeS4.classList.add("active");
        elements.nodeS4Out.innerHTML = `<span>Decrypting documents locally...</span>`;
        
        const cipherDocs = result.encrypted_documents;
        const decryptedDocs = [];
        
        Object.keys(cipherDocs).forEach(id => {
            const rawPayload = cipherDocs[id];
            let ciphertext = "";
            let class_name = "News";
            let title = "Document";
            
            try {
                if (rawPayload.startsWith("{")) {
                    const parsed = JSON.parse(rawPayload);
                    ciphertext = parsed.ciphertext;
                    class_name = parsed.class_name;
                    title = parsed.title;
                } else {
                    ciphertext = rawPayload;
                }
            } catch (err) {
                ciphertext = rawPayload;
            }
            
            const plaintext = encEngine.decrypt(ciphertext);
            const passed = plaintext.toLowerCase().includes(query);
            
            decryptedDocs.push({
                id: id,
                text: plaintext,
                passedFilter: passed,
                class_name: class_name,
                title: title
            });
        });
        
        let dHtml = "";
        if (decryptedDocs.length === 0) {
            dHtml = `<span>No matches returned from server.</span>`;
        } else {
            decryptedDocs.forEach(doc => {
                dHtml += `
                    <div class="viz-log-row ${doc.passedFilter ? 'highlight' : 'decoy'}">
                        <span>Doc ID ${doc.id}: decrypted text</span>
                        <span>${doc.passedFilter ? 'PASSED (Real Match)' : 'DISCARD (Decoy Match)'}</span>
                    </div>
                `;
            });
        }
        elements.nodeS4Out.innerHTML = dHtml;
        
        // Render Results
        const finalMatches = decryptedDocs.filter(d => d.passedFilter);
        addLog(`Cloud server returned ${Object.keys(cipherDocs).length} files blindly. Decrypted matches containing "${query}": ${finalMatches.length}`, "search");
        renderSearchResults(finalMatches, query);
        
    } catch (e) {
        console.error("Secure search failed:", e);
        alert("Search failed: " + e.toString());
    } finally {
        elements.searchVaultQuery.disabled = false;
        elements.btnRunVaultSearch.disabled = false;
    }
}

function resetPipelineUI() {
    elements.nodeS1Out.textContent = "-";
    elements.nodeS2Out.textContent = "Waiting...";
    elements.nodeS3Out.textContent = "Waiting...";
    elements.nodeS4Out.textContent = "Waiting...";
    
    elements.nodeS1.classList.remove("active");
    elements.nodeS2.classList.remove("active");
    elements.nodeS3.classList.remove("active");
    elements.nodeS4.classList.remove("active");
    
    elements.arrow1.classList.remove("active-arrow");
    elements.arrow2.classList.remove("active-arrow");
    elements.arrow3.classList.remove("active-arrow");
}

// Generate query pack
function generateShuffledQueries(realQuery, numDecoys = 3) {
    const decoyPool = ["sports", "weather", "music", "finance", "travel", "movies", "education", "politics", "health"];
    const filtered = decoyPool.filter(item => item !== realQuery.toLowerCase());
    
    const shuffled = [...filtered].sort(() => 0.5 - Math.random());
    const decoys = shuffled.slice(0, numDecoys);
    
    const pack = [realQuery, ...decoys];
    // shuffle
    for (let i = pack.length - 1; i > 0; i--) {
        const j = Math.floor(Math.random() * (i + 1));
        [pack[i], pack[j]] = [pack[j], pack[i]];
    }
    return pack;
}

// Display results
function renderSearchResults(matches, query) {
    elements.valResultsFound.textContent = `${matches.length} articles found`;
    elements.searchResultsBlock.classList.remove("hidden");
    
    if (matches.length === 0) {
        elements.searchResultsList.innerHTML = `
            <div class="table-empty-state" style="padding: 1.5rem !important;">
                <i data-lucide="frown"></i>
                <p>No matches found containing "${query}".</p>
            </div>
        `;
        lucide.createIcons();
        return;
    }
    
    let html = "";
    matches.forEach(match => {
        const plainDoc = state.clientPlaintextDocs[match.id] || { class_name: match.class_name || "News", title: match.title || "Document" };
        
        // Highlight keyword
        const regex = new RegExp(`(${escapeRegExp(query)})`, 'gi');
        const highlightedText = match.text.replace(regex, '<mark>$1</mark>');
        
        html += `
            <div class="result-item-card">
                <div class="result-meta-row">
                    <span>Document ID: ${match.id}</span>
                    <span>${plainDoc.class_name}</span>
                </div>
                <p class="result-text-body">${highlightedText}</p>
            </div>
        `;
    });
    
    elements.searchResultsList.innerHTML = html;
    elements.searchResultsBlock.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

function escapeRegExp(string) {
    return string.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

// -------------------------------------------------------------
// CUSTOM CSV INGESTION PIPELINE IMPLEMENTATION
// -------------------------------------------------------------

function parseCSV(text) {
    let lines = [];
    let row = [""];
    let inQuotes = false;
    
    for (let i = 0; i < text.length; i++) {
        let c = text[i];
        let next = text[i+1];
        
        if (c === '"') {
            if (inQuotes && next === '"') {
                row[row.length - 1] += '"';
                i++;
            } else {
                inQuotes = !inQuotes;
            }
        } else if (c === ',' && !inQuotes) {
            row.push("");
        } else if ((c === '\r' || c === '\n') && !inQuotes) {
            if (c === '\r' && next === '\n') {
                i++;
            }
            lines.push(row);
            row = [""];
        } else {
            row[row.length - 1] += c;
        }
    }
    if (row.length > 1 || row[0] !== "") {
        lines.push(row);
    }
    return lines.filter(r => r.length > 1 || r[0] !== "");
}

function initCSVSetupHandlers() {
    // Ingestion Method Switching Toggle
    elements.btnIngestDemo.addEventListener("click", () => {
        elements.btnIngestDemo.classList.add("active");
        elements.btnIngestCsv.classList.remove("active");
        elements.setupDemoSection.classList.remove("hidden");
        elements.setupCsvSection.classList.add("hidden");
    });
    
    elements.btnIngestCsv.addEventListener("click", () => {
        elements.btnIngestCsv.classList.add("active");
        elements.btnIngestDemo.classList.remove("active");
        elements.setupCsvSection.classList.remove("hidden");
        elements.setupDemoSection.classList.add("hidden");
    });
    
    // File Drop Zone click triggers file input picker
    elements.setupCsvDropZone.addEventListener("click", () => {
        elements.setupCsvPicker.click();
    });
    
    // Staged CSV picker change event
    elements.setupCsvPicker.addEventListener("change", (e) => {
        handleCSVStaging(e.target.files[0]);
    });
    
    // CSV Drop zone drag/drop styling & load
    elements.setupCsvDropZone.addEventListener("dragover", (e) => {
        e.preventDefault();
        elements.setupCsvDropZone.classList.add("drop-zone-active");
    });
    
    elements.setupCsvDropZone.addEventListener("dragleave", () => {
        elements.setupCsvDropZone.classList.remove("drop-zone-active");
    });
    
    elements.setupCsvDropZone.addEventListener("drop", (e) => {
        e.preventDefault();
        elements.setupCsvDropZone.classList.remove("drop-zone-active");
        handleCSVStaging(e.dataTransfer.files[0]);
    });
    
    // Cancel CSV staged upload
    elements.btnCsvCancel.addEventListener("click", (e) => {
        e.stopPropagation();
        cancelCSVStaging();
    });
    
    // Click Index & Upload Custom CSV button
    elements.btnSetupUploadCsv.addEventListener("click", runCustomCSVIndexing);
}

function handleCSVStaging(file) {
    if (!file) return;
    
    if (!file.name.endsWith(".csv")) {
        alert("Only `.csv` spreadsheets are supported for dataset ingestion.");
        return;
    }
    
    const sizeKb = (file.size / 1024).toFixed(1);
    state.stagedCSVFileName = file.name;
    
    const reader = new FileReader();
    reader.onload = function(e) {
        state.stagedCSVContent = e.target.result;
        
        try {
            const parsedLines = parseCSV(state.stagedCSVContent);
            if (parsedLines.length < 2) {
                alert("The CSV file must contain a header row and at least one document row.");
                cancelCSVStaging();
                return;
            }
            
            // Extract headers and data rows
            state.stagedCSVHeaders = parsedLines[0].map(h => h.trim());
            state.stagedCSVRows = parsedLines.slice(1);
            
            // Populate mapping dropdown selectors
            elements.mapIdCol.innerHTML = `<option value="__auto__">[Auto-increment ID]</option>` + 
                state.stagedCSVHeaders.map(h => `<option value="${h}">${h}</option>`).join("");
                
            elements.mapContentCol.innerHTML = state.stagedCSVHeaders.map(h => `<option value="${h}">${h}</option>`).join("");
            
            elements.mapCategoryCol.innerHTML = `<option value="__custom__">[Default Category: Custom]</option>` + 
                state.stagedCSVHeaders.map(h => `<option value="${h}">${h}</option>`).join("");
            
            // Try to auto-select columns based on header keywords
            state.stagedCSVHeaders.forEach((h, idx) => {
                const lower = h.toLowerCase();
                if (lower.includes("content") || lower.includes("description") || lower.includes("body") || lower.includes("text") || lower.includes("title")) {
                    elements.mapContentCol.selectedIndex = idx;
                }
                if (lower.includes("id") || lower.includes("index")) {
                    elements.mapIdCol.selectedIndex = idx + 1; // offset auto-increment option
                }
                if (lower.includes("category") || lower.includes("class") || lower.includes("genre")) {
                    elements.mapCategoryCol.selectedIndex = idx + 1; // offset default option
                }
            });
            
            // Show preview box & mapping options
            elements.csvPreviewName.textContent = state.stagedCSVFileName;
            elements.csvPreviewSize.textContent = `${sizeKb} KB (${state.stagedCSVRows.length} rows)`;
            
            elements.setupCsvDropZone.classList.add("hidden");
            elements.setupCsvPreview.classList.remove("hidden");
            elements.csvMappingBox.classList.remove("hidden");
            
            checkCSVUploadButtonState();
        } catch (err) {
            console.error("Error reading CSV file structure:", err);
            alert("Failed to parse CSV: " + err.toString());
            cancelCSVStaging();
        }
    };
    reader.readAsText(file);
}

function cancelCSVStaging() {
    state.stagedCSVContent = "";
    state.stagedCSVFileName = "";
    state.stagedCSVHeaders = [];
    state.stagedCSVRows = [];
    
    elements.setupCsvPreview.classList.add("hidden");
    elements.csvMappingBox.classList.add("hidden");
    elements.setupCsvDropZone.classList.remove("hidden");
    elements.btnSetupUploadCsv.setAttribute("disabled", "true");
    elements.setupCsvPicker.value = "";
}

function checkCSVUploadButtonState() {
    const hasKeys = state.encKey && state.idxKey;
    const hasStaged = state.stagedCSVRows.length > 0;
    
    if (hasKeys && hasStaged) {
        elements.btnSetupUploadCsv.removeAttribute("disabled");
    } else {
        elements.btnSetupUploadCsv.setAttribute("disabled", "true");
    }
}

// Listen for keys generate to enable custom csv uploader
elements.btnSetupGenKeys.addEventListener("click", () => {
    checkCSVUploadButtonState();
});
elements.setupEncKey.addEventListener("input", () => {
    checkCSVUploadButtonState();
});
elements.setupIdxKey.addEventListener("input", () => {
    checkCSVUploadButtonState();
});

async function runCustomCSVIndexing() {
    if (!state.encKey || !state.idxKey) {
        alert("Please generate security keys in Security Setup before indexing.");
        return;
    }
    
    if (state.stagedCSVRows.length === 0) {
        alert("Please select and load a valid CSV file first.");
        return;
    }
    
    elements.btnSetupUploadCsv.disabled = true;
    elements.setupProgressBlock.classList.remove("hidden");
    updateProgress("Ingesting custom CSV rows...", 5, "5%");
    
    try {
        const idColName = elements.mapIdCol.value;
        const contentColName = elements.mapContentCol.value;
        const categoryColName = elements.mapCategoryCol.value;
        
        const idIdx = state.stagedCSVHeaders.indexOf(idColName);
        const contentIdx = state.stagedCSVHeaders.indexOf(contentColName);
        const categoryIdx = state.stagedCSVHeaders.indexOf(categoryColName);
        
        const encEngine = new SimpleEncryption(state.encKey);
        const hmacEngine = new CustomHMAC(state.idxKey);
        const processor = new TextProcessor();
        
        const encryptedDocs = {};
        const secureIndex = {};
        
        addLog(`Initiating cryptographic indexing of custom CSV: "${state.stagedCSVFileName}"`, "system");
        
        const batchSize = 100;
        const rows = state.stagedCSVRows;
        
        for (let i = 0; i < rows.length; i += batchSize) {
            const chunk = rows.slice(i, i + batchSize);
            
            chunk.forEach((row, chunkIdx) => {
                const rowIndex = i + chunkIdx;
                
                // 1. Resolve Document ID
                let docId = rowIndex;
                if (idIdx !== -1 && row[idIdx]) {
                    const parsedId = parseInt(row[idIdx]);
                    if (!isNaN(parsedId)) {
                        docId = parsedId;
                    } else {
                        docId = row[idIdx].trim();
                    }
                }
                
                // 2. Resolve Text Content
                const docContent = contentIdx !== -1 && row[contentIdx] ? row[contentIdx] : "";
                
                // 3. Resolve Category
                const category = categoryIdx !== -1 && row[categoryIdx] ? row[categoryIdx] : "Custom";
                
                // 4. Resolve Title (First few words of text)
                let title = `Row #${docId}`;
                if (docContent) {
                    const words = docContent.split(/\s+/).filter(w => w.length > 0);
                    if (words.length > 0) {
                        title = words.slice(0, 5).join(" ") + (words.length > 5 ? "..." : "");
                    }
                }
                
                // XOR encrypt whole document text
                const combinedText = `${title} ${docContent}`;
                const cipherText = encEngine.encrypt(combinedText);
                
                // Package metadata and ciphertext
                encryptedDocs[docId] = JSON.stringify({
                    ciphertext: cipherText,
                    class_name: category,
                    title: title
                });
                
                // HMAC Secure indexing
                const keywords = processor.extractKeywords(combinedText);
                const uniqueKeywords = [...new Set(keywords)];
                
                uniqueKeywords.forEach(word => {
                    const token = hmacEngine.generateToken(word);
                    if (!secureIndex[token]) {
                        secureIndex[token] = [];
                    }
                    if (!secureIndex[token].includes(docId)) {
                        secureIndex[token].push(docId);
                    }
                });
            });
            
            const progressVal = 10 + Math.floor((i / rows.length) * 75);
            updateProgress("Encrypting and indexing custom CSV...", progressVal, `${progressVal}%`);
            await new Promise(r => setTimeout(r, 10));
        }
        
        updateProgress("Uploading custom encrypted database to server...", 90, "90%");
        const uploadResponse = await fetch("/api/upload-encrypted", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
                encrypted_documents: encryptedDocs,
                secure_index: secureIndex
            })
        });
        
        const uploadResult = await uploadResponse.json();
        
        if (uploadResult.success) {
            updateProgress("Completed successfully!", 100, "100%");
            state.isIndexed = true;
            state.serverEncryptedDocs = encryptedDocs;
            state.serverSecureIndex = secureIndex;
            
            elements.dashStatDocs.textContent = uploadResult.stored_docs;
            elements.dashStatTokens.textContent = uploadResult.stored_tokens;
            
            addLog(`Custom CSV dataset upload completed successfully. Secured ${rows.length} documents.`, "upload");
            
            reconstructPlaintextVault();
            
            // Enable search elements
            elements.searchVaultQuery.removeAttribute("disabled");
            elements.btnRunVaultSearch.removeAttribute("disabled");
            
            // Populate suggested keywords from new dataset (take first 7 keywords)
            let suggestedKeywords = [];
            const allDocIds = Object.keys(state.clientPlaintextDocs);
            if (allDocIds.length > 0) {
                const sampleText = allDocIds.slice(0, 10).map(id => state.clientPlaintextDocs[id].description).join(" ");
                const cleanWords = processor.extractKeywords(sampleText);
                suggestedKeywords = [...new Set(cleanWords)].slice(0, 7);
            }
            if (suggestedKeywords.length > 0) {
                elements.searchChipContainer.innerHTML = suggestedKeywords.map(k => `<button class="chip-btn">${k}</button>`).join("");
                
                // Rebind event listeners to new chips
                const chips = elements.searchChipContainer.querySelectorAll(".chip-btn");
                chips.forEach(chip => {
                    chip.addEventListener("click", () => {
                        elements.searchVaultQuery.value = chip.textContent;
                        runSearchQuery();
                    });
                });
            }
            
            await new Promise(r => setTimeout(r, 1200));
            elements.setupProgressBlock.classList.add("hidden");
            cancelCSVStaging();
            
            // Redirect to Storage Explorer
            elements.tabs.forEach(t => {
                if (t.getAttribute("data-target") === "panel-vault") {
                    t.click();
                }
            });
            
            alert(`Custom dataset uploaded successfully! Secured ${rows.length} documents.`);
        } else {
            alert("Upload failed: " + uploadResult.message);
        }
    } catch (e) {
        console.error("Custom CSV ingestion failed:", e);
        alert("Custom CSV ingestion failed: " + e.toString());
    } finally {
        elements.btnSetupUploadCsv.disabled = false;
    }
}
