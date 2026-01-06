// Biến lưu tooltip hiện tại
let currentTooltip = null;
let isExtensionValid = true;

// Kiểm tra extension context còn valid không
function checkExtensionContext() {
    try {
        if (chrome.runtime && chrome.runtime.id) {
            return true;
        }
    } catch (e) {
        isExtensionValid = false;
        return false;
    }
    isExtensionValid = false;
    return false;
}

// Danh sách các pattern nguy hiểm
const dangerousPatterns = [
    /bit\.ly|tinyurl\.com|goo\.gl|t\.co/i,
    /\.exe|\.bat|\.cmd|\.scr|\.vbs|\.ps1/i,
    /phishing|malware|virus|hack/i,
    /[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/,
    /[а-яА-Я]/,
    /@.+\//,
    /data:|javascript:|file:/i,
];

// Kiểm tra URL có nguy hiểm không
function checkURLSafety(url) {
    try {
        // Kiểm tra protocol nguy hiểm trước
        if (/^(javascript|data|file|vbscript):/i.test(url)) {
            return {
                safe: false,
                reason: "Protocol nguy hiểm",
                risk: "high",
            };
        }

        const urlObj = new URL(url);

        // Kiểm tra các pattern nguy hiểm
        for (let pattern of dangerousPatterns) {
            if (pattern.test(url)) {
                return {
                    safe: false,
                    reason: "Phát hiện pattern nguy hiểm",
                    risk: "high",
                };
            }
        }

        // Kiểm tra protocol hợp lệ
        if (!["http:", "https:"].includes(urlObj.protocol)) {
            return {
                safe: false,
                reason: "Protocol không an toàn: " + urlObj.protocol,
                risk: "high",
            };
        }

        // Kiểm tra domain quá dài
        if (urlObj.hostname.length > 50) {
            return {
                safe: false,
                reason: "Domain nghi ngờ (quá dài)",
                risk: "medium",
            };
        }

        // Kiểm tra quá nhiều subdomain
        const subdomains = urlObj.hostname.split(".");
        if (subdomains.length > 4) {
            return {
                safe: false,
                reason: "Quá nhiều subdomain",
                risk: "medium",
            };
        }

        // Kiểm tra domain chứa nhiều số (dấu hiệu phishing)
        const digitCount = (urlObj.hostname.match(/\d/g) || []).length;
        if (digitCount > 5) {
            return {
                safe: false,
                reason: "Domain chứa quá nhiều số",
                risk: "medium",
            };
        }

        return {
            safe: true,
            reason: "Link có vẻ an toàn",
            risk: "low",
        };
    } catch (e) {
        return {
            safe: false,
            reason: "URL không hợp lệ",
            risk: "high",
        };
    }
}

// FEAT 1: Phân tích khi bôi đen text
document.addEventListener("mouseup", function (e) {
    if (!isExtensionValid || !checkExtensionContext()) return;

    setTimeout(() => {
        if (!isExtensionValid) return;

        const selection = window.getSelection();
        const selectedText = selection.toString().trim();

        if (!selectedText) {
            removeTooltip();
            return;
        }

        // Regex để tìm URL
        const urlRegex =
            /(https?:\/\/[^\s]+)|(www\.[^\s]+)|([a-zA-Z0-9-]+\.[a-zA-Z]{2,}[^\s]*)/g;
        const matches = selectedText.match(urlRegex);

        if (matches && matches.length > 0) {
            let url = matches[0];

            // Thêm https:// nếu thiếu
            if (!url.startsWith("http")) {
                url = "https://" + url;
            }

            const safety = checkURLSafety(url);
            showTooltip(e.pageX, e.pageY, url, safety);
        } else {
            removeTooltip();
        }
    }, 10);
});

// Hiển thị tooltip phân tích
function showTooltip(x, y, url, safety) {
    if (!isExtensionValid) return;

    removeTooltip();

    const tooltip = document.createElement("div");
    tooltip.className = "link-scanner-tooltip";
    tooltip.innerHTML = `
    <div class="scanner-header ${safety.safe ? "safe" : "danger"}">
      <span class="scanner-icon">${safety.safe ? "✓" : "⚠"}</span>
      <span class="scanner-title">${
          safety.safe ? "Link An Toàn" : "Cảnh Báo!"
      }</span>
    </div>
    <div class="scanner-body">
      <div class="scanner-url">${escapeHtml(truncateURL(url))}</div>
      <div class="scanner-reason">${escapeHtml(safety.reason)}</div>
      <div class="scanner-risk">Mức độ: <span class="risk-${
          safety.risk
      }">${getRiskText(safety.risk)}</span></div>
    </div>
  `;

    // Đảm bảo tooltip không ra ngoài màn hình
    const maxX = window.innerWidth - 350;
    const maxY = window.innerHeight - 200;

    tooltip.style.left = Math.min(x, maxX) + "px";
    tooltip.style.top = Math.min(y + 20, maxY) + "px";

    document.body.appendChild(tooltip);
    currentTooltip = tooltip;

    // Auto remove sau 5s
    setTimeout(removeTooltip, 5000);
}

function removeTooltip() {
    if (currentTooltip) {
        try {
            currentTooltip.remove();
        } catch (e) {
            // Ignore error if already removed
        }
        currentTooltip = null;
    }
}

function truncateURL(url) {
    if (url.length > 60) {
        return url.substring(0, 57) + "...";
    }
    return url;
}

function getRiskText(risk) {
    const texts = {
        low: "Thấp",
        medium: "Trung Bình",
        high: "Cao",
    };
    return texts[risk] || "Không rõ";
}

function escapeHtml(text) {
    const div = document.createElement("div");
    div.textContent = text;
    return div.innerHTML;
}

// FEAT 2: Chặn và cảnh báo khi click link
document.addEventListener(
    "click",
    function (e) {
        if (!isExtensionValid || !checkExtensionContext()) return;

        const link = e.target.closest("a");

        if (!link || !link.href) return;

        // Bỏ qua các link nội bộ (anchor links)
        if (link.href.startsWith("#")) return;

        const safety = checkURLSafety(link.href);

        if (!safety.safe) {
            e.preventDefault();
            e.stopPropagation();

            showWarningModal(link.href, safety, () => {
                // Nếu user vẫn muốn tiếp tục
                window.location.href = link.href;
            });

            return false;
        }
    },
    true
);

// Hiển thị modal cảnh báo
function showWarningModal(url, safety, onContinue) {
    if (!isExtensionValid) return;

    // Xóa modal cũ nếu có
    const oldModal = document.querySelector(".link-scanner-modal");
    if (oldModal) oldModal.remove();

    const modal = document.createElement("div");
    modal.className = "link-scanner-modal";
    modal.innerHTML = `
    <div class="modal-content">
      <div class="modal-header danger">
        <span class="modal-icon">⚠️</span>
        <h2>CẢNH BÁO: Link Không An Toàn!</h2>
      </div>
      <div class="modal-body">
        <p><strong>URL:</strong></p>
        <div class="modal-url">${escapeHtml(url)}</div>
        <p><strong>Lý do:</strong> ${escapeHtml(safety.reason)}</p>
        <p><strong>Mức độ nguy hiểm:</strong> <span class="risk-${
            safety.risk
        }">${getRiskText(safety.risk)}</span></p>
        <p class="modal-warning">⚠️ Truy cập link này có thể gây nguy hiểm cho thiết bị của bạn!</p>
      </div>
      <div class="modal-footer">
        <button class="btn-safe" id="btnBack-${Date.now()}">← Quay Lại An Toàn</button>
        <button class="btn-danger" id="btnContinue-${Date.now()}">Tiếp Tục Rủi Ro →</button>
      </div>
    </div>
  `;

    document.body.appendChild(modal);

    const timestamp = Date.now();
    const btnBack = document.getElementById(`btnBack-${timestamp}`);
    const btnContinue = document.getElementById(`btnContinue-${timestamp}`);

    if (btnBack) {
        btnBack.addEventListener("click", () => {
            modal.remove();
        });
    }

    if (btnContinue) {
        btnContinue.addEventListener("click", () => {
            modal.remove();
            onContinue();
        });
    }

    // Click bên ngoài để đóng
    modal.addEventListener("click", (e) => {
        if (e.target === modal) {
            modal.remove();
        }
    });
}

// Cleanup khi extension bị unload
window.addEventListener("unload", () => {
    isExtensionValid = false;
    removeTooltip();
});

// Log khi extension được load
console.log("🛡️ Link Safety Scanner activated!");
