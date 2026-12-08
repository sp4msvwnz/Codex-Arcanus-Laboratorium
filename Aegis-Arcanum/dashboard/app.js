
"use strict";

const history = [];

const MAX_SAMPLES = 60;
const REFRESH_INTERVAL = 2000;

const element = (id) => document.getElementById(id);


function updateTable(id, rows) {

    const body = element(id);

    body.replaceChildren();

    for (const row of rows) {

        const tr = document.createElement("tr");

        for (const value of row) {

            const td = document.createElement("td");

            td.textContent = String(value ?? "--");

            tr.appendChild(td);
        }

        body.appendChild(tr);
    }
}


function endpoint(address, port) {

    return `[${address}]:${port}`;
}


function drawChart() {

    const canvas = element("traffic-chart");
    const ctx = canvas.getContext("2d");

    const width = canvas.width;
    const height = canvas.height;

    ctx.clearRect(0, 0, width, height);

    const maximum = Math.max(
        1,
        ...history.map(
            sample => Math.max(
                sample.download,
                sample.upload
            )
        )
    );

    ctx.strokeStyle = "#343b58";
    ctx.lineWidth = 1;

    for (let i = 0; i <= 4; i++) {

        const y = 15 + i * (height - 30) / 4;

        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
    }

    function plot(key, color) {

        ctx.beginPath();

        ctx.strokeStyle = color;
        ctx.lineWidth = 2.5;

        history.forEach((sample, index) => {

            const x =
                15 + index * (width - 30)
                / Math.max(1, history.length - 1);

            const y =
                height - 15 -
                sample[key] / maximum * (height - 30);

            if (index === 0) {
                ctx.moveTo(x, y);
            } else {
                ctx.lineTo(x, y);
            }
        });

        ctx.stroke();
    }

    plot("download", "#7aa2f7");
    plot("upload", "#bb9af7");
}


function updateDashboard(data) {

    const traffic = data.traffic;

    element("download").textContent =
        traffic.download_mbps.toFixed(2);

    element("upload").textContent =
        traffic.upload_mbps.toFixed(2);

    element("connection-count").textContent =
        data.connections.length;

    element("interface").textContent =
        traffic.interface;

    updateTable(
        "interfaces",
        data.interfaces.map(item => [
            item.name,
            item.protocol,
            item.status,
            item.address
        ])
    );

    updateTable(
        "connections",
        data.connections.map(item => [
            item.process,
            item.pid,
            endpoint(
                item.local_address,
                item.local_port
            ),
            endpoint(
                item.remote_address,
                item.remote_port
            ),
            item.state
        ])
    );

    history.push({
        download: traffic.download_mbps,
        upload: traffic.upload_mbps
    });

    if (history.length > MAX_SAMPLES) {
        history.shift();
    }

    drawChart();
}


function updateSecurity(report, connections = []) {

    const fields = [
        "security-established",
        "security-listeners",
        "security-loopback",
        "security-findings"
    ];

    if (!report ||
        report.error ||
        !Array.isArray(report.findings)) {

        for (const id of fields) {
            element(id).textContent = "--";
        }

        element("security-status").textContent =
            "ARCHIVUM | Analysis unavailable";

        element("security-status").className =
            "security-warning";

        updateTable("security-table", []);

        return;
    }

    element("security-established").textContent =
        report.established;

    element("security-listeners").textContent =
        report.listeners;

    element("security-loopback").textContent =
        report.loopback_listeners;

    element("security-findings").textContent =
        report.findings.length;

    const rows = report.findings.map(finding => {

        const connection = connections.find(
            item =>
                item.pid === finding.pid &&
                item.local_port === finding.port &&
                item.state === "LISTEN"
        );

        const process =
            connection?.process ?? "Unknown";

        let recommendation;

        if (finding.rule === "WILDCARD_LISTENER") {

            recommendation =
                "Review potential network exposure";

        } else {

            recommendation =
                "Verify intended network access";
        }

        return [
            finding.rule,
            process,
            finding.pid,
            finding.port,
            recommendation
        ];
    });

    updateTable("security-table", rows);

    const status = element("security-status");

    if (report.findings.length === 0) {

        status.textContent =
            "No matching exposure findings";

        status.className = "security-normal";

    } else {

        status.textContent =
            `${report.findings.length} socket(s) require review`;

        status.className = "security-warning";
    }
}

async function refresh() {

    try {

        const response = await fetch(
            "/api/snapshot",
            {
                cache: "no-store",
                headers: {
                    "X-Aegis-Client": "Visorium"
                },
                signal: AbortSignal.timeout(20000)
            }
        );

        if (!response.ok) {
            throw new Error(`HTTP ${response.status}`);
        }

        const data = await response.json();

        updateDashboard(data);
	updateSecurity(data.security, data.connections);

        element("status").textContent =
            "MONITORING | " +
            new Date().toLocaleTimeString();

    } catch (error) {

        element("status").textContent =
            "OFFLINE | Measurements may be outdated";

        console.error(error);
	updateSecurity(null);
    } finally {

        setTimeout(refresh, REFRESH_INTERVAL);
    }
}


refresh();

async function analyzeDomain(event) {

    event.preventDefault();

    const domain =
        element("scutum-domain").value.trim();

    const button = element("scutum-button");
    const decision = element("scutum-decision");

    button.disabled = true;

    decision.textContent = "ANALYZING...";
    decision.className = "";

    element("scutum-normalized").textContent =
        "Domain: --";

    element("scutum-rule").textContent =
        "Matched rule: --";

    element("scutum-count").textContent =
        "Policy count: --";

    element("scutum-policies").replaceChildren();

    try {

        const query = new URLSearchParams({
            domain: domain
        });

        const response = await fetch(
            `/api/scutum?${query}`,
            {
                cache: "no-store",

                headers: {
                    "X-Aegis-Client": "Visorium"
                },

                signal: AbortSignal.timeout(5000)
            }
        );

        const result = await response.json();

        if (!response.ok) {

            throw new Error(
                result.error ?? "Analysis failed"
            );
        }

        decision.textContent =
            result.decision.replaceAll("_", " ");

        decision.className =
            result.decision === "WOULD_BLOCK"
            ? "scutum-blocked"
            : "scutum-allowed";

        element("scutum-normalized").textContent =
            `Domain: ${result.domain}`;

        element("scutum-rule").textContent =
            `Matched rule: ${result.matched_rule ?? "None"}`;

        element("scutum-count").textContent =
            `Policy count: ${result.policy_count}`;

        const policies = element("scutum-policies");

        for (const rule of result.policies) {

            const item = document.createElement("li");

            item.textContent = rule;

            policies.appendChild(item);
        }

    } catch (error) {

        decision.textContent = "ANALYSIS UNAVAILABLE";

        decision.className = "security-warning";

        element("scutum-rule").textContent =
            error.message;

    } finally {

        button.disabled = false;
    }
}


element("scutum-form").addEventListener(
    "submit",
    analyzeDomain
);


async function investigateDomain(event) {

    event.preventDefault();

    const domain =
        element("oraculum-domain").value.trim();

    const consent = element("oraculum-consent");
    const button = element("oraculum-button");

    const classification =
        element("oraculum-classification");

    const categories = [
        "malicious",
        "suspicious",
        "harmless",
        "undetected"
    ];

    if (!consent.checked) {
        return;
    }

    button.disabled = true;
    consent.checked = false;

    classification.textContent = "INVESTIGATING...";
    classification.className = "";

    element("oraculum-status").textContent =
        "Requesting intelligence";

    element("oraculum-source").textContent =
        "Source: --";

    element("oraculum-date").textContent =
        "Last analysis: --";

    for (const category of categories) {

        element(
            `oraculum-${category}`
        ).textContent = "--";
    }

    try {

        const response = await fetch(
            "/api/oraculum",
            {
                method: "POST",

                cache: "no-store",

                headers: {
                    "Content-Type": "application/json",
                    "X-Aegis-Client": "Visorium"
                },

                body: JSON.stringify({
                    domain: domain,
                    authorized: true
                }),

                signal: AbortSignal.timeout(20000)
            }
        );

        const report = await response.json();

        if (!response.ok) {

            throw new Error(
                report.error ?? "Lookup failed"
            );
        }

        classification.textContent =
            report.classification.replaceAll("_", " ");

        classification.className =
            report.malicious > 0
            ? "scutum-blocked"
            : report.suspicious > 0
            ? "security-warning"
            : "oraculum-neutral";

        for (const category of categories) {

            element(
                `oraculum-${category}`
            ).textContent = report[category];
        }

        element("oraculum-status").textContent =
            report.cached
            ? "Status: Cached report"
            : "Status: Retrieved from API";

        element("oraculum-source").textContent =
            `Source: ${report.source}`;

        const date = report.last_analysis_date
            ? new Date(
                report.last_analysis_date * 1000
            ).toLocaleString()
            : "Unavailable";

        element("oraculum-date").textContent =
            `Last analysis: ${date}`;

    } catch (error) {

        classification.textContent =
            "INTELLIGENCE UNAVAILABLE";

        classification.className =
            "security-warning";

        element("oraculum-status").textContent =
            error.message;

    } finally {

        button.disabled = false;
    }
}


element("oraculum-form").addEventListener(
    "submit",
    investigateDomain
);

