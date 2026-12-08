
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

        element("status").textContent =
            "MONITORING | " +
            new Date().toLocaleTimeString();

    } catch (error) {

        element("status").textContent =
            "OFFLINE | Measurements may be outdated";

        console.error(error);

    } finally {

        setTimeout(refresh, REFRESH_INTERVAL);
    }
}


refresh();

