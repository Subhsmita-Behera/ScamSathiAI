
const $ = (selector) => document.querySelector(selector);

const messageInput = $("#message-input");
const urlInput = $("#url-input");
const messageButton = $("#analyze-message-btn");
const urlButton = $("#check-url-btn");

const escapeHTML = (value) =>
    String(value ?? "").replace(/[&<>"']/g, (character) => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#039;"
    })[character]);

function riskClass(level) {
    const normalized = String(level || "").toLowerCase();

    if (normalized === "high") return "risk-high";
    if (normalized === "medium") return "risk-medium";
    if (normalized === "low") return "risk-low";

    return "risk-unknown";
}

function showError(container, message) {
    container.innerHTML = `
        <div class="error-message" role="alert">
            ${escapeHTML(message)}
        </div>
    `;
}

function showResult(container, result, type) {
    const level = result.level || "Unknown";
    const cssClass = riskClass(level);
    const score = Math.max(0, Math.min(100, Number(result.score) || 0));
    const reasons = Array.isArray(result.reasons) ? result.reasons : [];

    const hostname = result.hostname
        ? `<p class="muted">Hostname: <strong>${escapeHTML(result.hostname)}</strong></p>`
        : "";

    container.innerHTML = `
        <div class="result-card">
            <div class="result-top">
                <h3>${escapeHTML(type)} assessment</h3>
                <span class="risk-badge ${cssClass}">
                    ${escapeHTML(level.toUpperCase())} RISK
                </span>
            </div>

            <div>
                <strong>${score}/100</strong>
                <span class="muted"> · Indicator score</span>
            </div>

            <div class="score-line" aria-label="Risk indicator score ${score} out of 100">
                <div class="score-fill ${cssClass}" style="width: ${score}%"></div>
            </div>

            ${hostname}

            <strong>Indicators found</strong>
            <ul class="reason-list">
                ${reasons.map(reason => `<li>${escapeHTML(reason)}</li>`).join("")}
            </ul>

            <div class="disclaimer">
                This is a rule-based assessment, not a guarantee.
                A low score does not mean the content is safe.
            </div>
        </div>
    `;
}

async function apiRequest(url, options = {}) {
    const response = await fetch(url, {
        ...options,
        headers: {
            "Content-Type": "application/json",
            ...(options.headers || {})
        }
    });

    let data;

    try {
        data = await response.json();
    } catch {
        throw new Error("The server returned an unexpected response.");
    }

    if (!response.ok) {
        throw new Error(data.error || "The request could not be completed.");
    }

    return data;
}

async function analyzeMessage() {
    const message = messageInput.value.trim();
    const resultContainer = $("#message-result");

    if (!message) {
        showError(resultContainer, "Please enter a message first.");
        messageInput.focus();
        return;
    }

    messageButton.disabled = true;
    messageButton.textContent = "Analyzing...";

    try {
        const result = await apiRequest("/api/analyze-message", {
            method: "POST",
            body: JSON.stringify({ message })
        });

        showResult(resultContainer, result, "Message");
        await refreshDashboard();
    } catch (error) {
        showError(resultContainer, error.message);
    } finally {
        messageButton.disabled = false;
        messageButton.innerHTML = 'Analyze Message <span>→</span>';
    }
}

async function checkURL() {
    const url = urlInput.value.trim();
    const resultContainer = $("#url-result");

    if (!url) {
        showError(resultContainer, "Please enter a URL first.");
        urlInput.focus();
        return;
    }

    urlButton.disabled = true;
    urlButton.textContent = "Checking...";

    try {
        const result = await apiRequest("/api/check-url", {
            method: "POST",
            body: JSON.stringify({ url })
        });

        showResult(resultContainer, result, "URL");
        await refreshDashboard();
    } catch (error) {
        showError(resultContainer, error.message);
    } finally {
        urlButton.disabled = false;
        urlButton.textContent = "Check URL →";
    }
}

function formatDate(value) {
    if (!value) return "—";

    const date = new Date(value);

    if (Number.isNaN(date.getTime())) return "—";

    return date.toLocaleString([], {
        year: "numeric",
        month: "short",
        day: "numeric",
        hour: "2-digit",
        minute: "2-digit"
    });
}

function renderHistory(items) {
    const body = $("#history-body");

    if (!Array.isArray(items) || items.length === 0) {
        body.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    No scans yet. Try analyzing a message or URL above.
                </td>
            </tr>
        `;
        return;
    }

    body.innerHTML = items.map(item => {
        const input = String(item.input || "");
        const shortInput = input.length > 90
            ? input.slice(0, 90) + "…"
            : input;

        const cssClass = riskClass(item.level);

        return `
            <tr>
                <td>
                    <div class="history-type">${escapeHTML(item.type)}</div>
                    <div class="history-input"
                         title="${escapeHTML(input)}">
                        ${escapeHTML(shortInput)}
                    </div>
                </td>
                <td>${Number(item.score) || 0}/100</td>
                <td>
                    <span class="risk-badge ${cssClass}">
                        ${escapeHTML(item.level)}
                    </span>
                </td>
                <td>${escapeHTML(formatDate(item.created_at))}</td>
                <td>
                    <button class="delete-button"
                            data-delete-id="${Number(item.id)}"
                            aria-label="Delete scan ${Number(item.id)}">
                        Delete
                    </button>
                </td>
            </tr>
        `;
    }).join("");
}

async function loadHistory() {
    const body = $("#history-body");

    try {
        const items = await apiRequest("/api/history");
        renderHistory(items);
    } catch (error) {
        body.innerHTML = `
            <tr>
                <td colspan="5" class="empty-state">
                    Could not load history: ${escapeHTML(error.message)}
                </td>
            </tr>
        `;
    }
}

async function deleteScan(id) {
    if (!Number.isInteger(id) || id < 1) return;

    if (!window.confirm("Delete this scan from your history?")) return;

    try {
        await apiRequest(`/api/history/${id}`, {
            method: "DELETE"
        });

        await refreshDashboard();
    } catch (error) {
        window.alert(error.message);
    }
}

async function clearHistory() {
    const confirmed = window.confirm(
        "Delete ALL saved scan history? This cannot be undone."
    );

    if (!confirmed) return;

    const button = $("#clear-history-btn");
    button.disabled = true;

    try {
        await apiRequest("/api/history", {
            method: "DELETE"
        });

        $("#message-result").innerHTML = "";
        $("#url-result").innerHTML = "";

        await refreshDashboard();
    } catch (error) {
        window.alert(error.message);
    } finally {
        button.disabled = false;
    }
}

function renderRiskChart(counts) {
    const chart = $("#risk-chart");
    const levels = [
        { name: "High risk", key: "High", css: "bar-high" },
        { name: "Medium risk", key: "Medium", css: "bar-medium" },
        { name: "Low risk", key: "Low", css: "bar-low" }
    ];

    const total = levels.reduce(
        (sum, item) => sum + (Number(counts[item.key]) || 0), 0
    );

    chart.innerHTML = levels.map(item => {
        const count = Number(counts[item.key]) || 0;
        const percentage = total ? (count / total) * 100 : 0;

        return `
            <div class="chart-row">
                <div class="chart-label">
                    <span>${item.name}</span>
                    <strong>${count}</strong>
                </div>
                <div class="chart-track">
                    <div class="chart-bar ${item.css}"
                         style="width: ${percentage}%"></div>
                </div>
            </div>
        `;
    }).join("") + `
        <p class="chart-footnote">
            Based on ${total} saved assessments. These are heuristic risk labels.
        </p>
    `;
}

function renderTypeChart(counts) {
    const chart = $("#type-chart");
    const messageCount = Number(counts.Message) || 0;
    const urlCount = Number(counts.URL) || 0;
    const total = messageCount + urlCount;

    const items = [
        { label: "Messages", count: messageCount, css: "bar-message" },
        { label: "URLs", count: urlCount, css: "bar-url" }
    ];

    chart.innerHTML = items.map(item => {
        const percentage = total ? (item.count / total) * 100 : 0;

        return `
            <div class="chart-row">
                <div class="chart-label">
                    <span>${item.label}</span>
                    <strong>${item.count}</strong>
                </div>
                <div class="chart-track">
                    <div class="chart-bar ${item.css}"
                         style="width: ${percentage}%"></div>
                </div>
            </div>
        `;
    }).join("") + `
        <p class="chart-footnote">
            ${total} total saved scans.
        </p>
    `;
}

async function loadStats() {
    const stats = await apiRequest("/api/stats");

    $("#total-scans").textContent = stats.total_scans ?? 0;
    $("#high-count").textContent = stats.risk_counts?.High ?? 0;
    $("#message-count").textContent = stats.type_counts?.Message ?? 0;
    $("#url-count").textContent = stats.type_counts?.URL ?? 0;

    renderRiskChart(stats.risk_counts || {});
    renderTypeChart(stats.type_counts || {});
}

async function refreshDashboard() {
    const results = await Promise.allSettled([
        loadHistory(),
        loadStats()
    ]);

    if (results.some(result => result.status === "rejected")) {
        console.warn("Some dashboard data could not be refreshed.");
    }
}

messageButton.addEventListener("click", analyzeMessage);
urlButton.addEventListener("click", checkURL);

messageInput.addEventListener("input", () => {
    $("#message-length").textContent =
        `${messageInput.value.length} / 10000`;
});

messageInput.addEventListener("keydown", event => {
    if ((event.ctrlKey || event.metaKey) &&
        event.key === "Enter") {
        analyzeMessage();
    }
});

urlInput.addEventListener("keydown", event => {
    if (event.key === "Enter") {
        checkURL();
    }
});

$("#refresh-history-btn").addEventListener("click", refreshDashboard);
$("#clear-history-btn").addEventListener("click", clearHistory);

$("#history-body").addEventListener("click", event => {
    const button = event.target.closest("[data-delete-id]");
    if (!button) return;

    deleteScan(Number(button.dataset.deleteId));
});

document.querySelectorAll(".nav-link").forEach(link => {
    link.addEventListener("click", () => {
        document.querySelectorAll(".nav-link").forEach(item => {
            item.classList.remove("active");
        });

        link.classList.add("active");
    });
});

refreshDashboard();
