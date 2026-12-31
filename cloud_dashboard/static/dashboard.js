
"use strict";

const API_ENDPOINTS = {
    events: "/api/events",
    processes: "/api/processes",
    alerts: "/api/alerts"
};

function escapeHTML(value) {
    return String(value ?? "").replace(/[&<>"']/g, character => ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;"
    })[character]);
}

function displayValue(value) {
    return value === null || value === undefined || value === ""
        ? "N/A"
        : escapeHTML(value);
}

function showMessage(tableId, columns, message) {
    document.getElementById(tableId).innerHTML =
        `<tr><td class="empty" colspan="${columns}">${escapeHTML(message)}</td></tr>`;
}

async function fetchData(endpoint) {
    const response = await fetch(endpoint, {
        method: "GET",
        credentials: "same-origin",
        headers: {
            "Accept": "application/json"
        }
    });

    if (response.status === 401 || response.status === 403) {
        window.location.href = "/login";
        throw new Error("Authentication required");
    }

    if (!response.ok) {
        throw new Error(`Request failed: HTTP ${response.status}`);
    }

    const data = await response.json();

    if (!Array.isArray(data)) {
        throw new Error("Invalid server response");
    }

    return data;
}

function renderFiles(events) {
    const table = document.getElementById("fileTable");

    document.getElementById("totalFiles").textContent = events.length;
    document.getElementById("fileCount").textContent =
        `${events.length} records`;

    if (!events.length) {
        showMessage("fileTable", 5, "No file events found.");
        return;
    }

    table.innerHTML = events.map(event => `
        <tr>
            <td>${displayValue(event.timestamp)}</td>
            <td>${displayValue(event.event_type)}</td>
            <td>${displayValue(event.file_name)}</td>
            <td>${displayValue(event.process_name)}</td>
            <td>${displayValue(event.status)}</td>
        </tr>
    `).join("");
}

function renderProcesses(processes) {
    const table = document.getElementById("processTable");

    document.getElementById("totalProcesses").textContent =
        processes.length;

    document.getElementById("processCount").textContent =
        `${processes.length} records`;

    if (!processes.length) {
        showMessage("processTable", 4, "No process events found.");
        return;
    }

    table.innerHTML = processes.map(process => `
        <tr>
            <td>${displayValue(process.timestamp)}</td>
            <td>${displayValue(process.process_name)}</td>
            <td>${displayValue(process.process_id)}</td>
            <td>${displayValue(process.command_line)}</td>
        </tr>
    `).join("");
}

function renderAlerts(alerts) {
    const table = document.getElementById("alertTable");

    document.getElementById("totalAlerts").textContent =
        alerts.length;

    document.getElementById("alertCount").textContent =
        `${alerts.length} records`;

    const critical = alerts.filter(alert =>
        String(alert.severity || "").toLowerCase() === "critical"
    ).length;

    document.getElementById("criticalAlerts").textContent = critical;

    if (!alerts.length) {
        showMessage("alertTable", 5, "No security alerts found.");
        return;
    }

    table.innerHTML = alerts.map(alert => {
        const severity = String(alert.severity || "").toLowerCase();
        const allowedSeverity = ["critical", "high", "medium", "low"]
            .includes(severity) ? severity : "";

        return `
            <tr>
                <td>${displayValue(alert.timestamp)}</td>
                <td>${displayValue(alert.alert_type)}</td>
                <td>${displayValue(alert.description)}</td>
                <td class="severity ${allowedSeverity}">
                    ${displayValue(alert.severity)}
                </td>
                <td>${displayValue(alert.status)}</td>
            </tr>
        `;
    }).join("");
}

async function loadDashboard() {
    const results = await Promise.allSettled([
        fetchData(API_ENDPOINTS.events),
        fetchData(API_ENDPOINTS.processes),
        fetchData(API_ENDPOINTS.alerts)
    ]);

    const renderers = [
        [renderFiles, "fileTable", 5, "Unable to load file events."],
        [renderProcesses, "processTable", 4, "Unable to load process events."],
        [renderAlerts, "alertTable", 5, "Unable to load security alerts."]
    ];

    let successful = 0;

    results.forEach((result, index) => {
        if (result.status === "fulfilled") {
            renderers[index][0](result.value);
            successful++;
        } else {
            showMessage(
                renderers[index][1],
                renderers[index][2],
                renderers[index][3]
            );
            console.error(result.reason);
        }
    });

    document.getElementById("lastUpdated").textContent =
        successful === 3
            ? `Last updated: ${new Date().toLocaleTimeString()}`
            : `Some data unavailable: ${new Date().toLocaleTimeString()}`;
}

loadDashboard();

setInterval(loadDashboard, 10000);
