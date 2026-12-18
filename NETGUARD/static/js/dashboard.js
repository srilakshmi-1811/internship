
// =====================================
// NETGUARD - DASHBOARD JAVASCRIPT
// DOUGHNUT CHART REMOVED
// =====================================


// DASHBOARD ELEMENTS

const scanForm = document.getElementById("scanForm");
const targetInput = document.getElementById("targetIP");
const scanButton = document.getElementById("scanButton");
const scanMessage = document.getElementById("scanMessage");

const totalPorts = document.getElementById("totalPorts");
const openPorts = document.getElementById("openPorts");
const closedPorts = document.getElementById("closedPorts");
const filteredPorts = document.getElementById("filteredPorts");
const scanStatus = document.getElementById("scanStatus");

const resultsBody = document.getElementById("resultsBody");
const historyBody = document.getElementById("historyBody");


// =====================================
// CHART COLORS
// =====================================

const chartColors = {
    open: "#22c55e",
    closed: "#64748b",
    filtered: "#f59e0b"
};

const portColors = [
    chartColors.open,
    chartColors.closed,
    chartColors.filtered
];


// =====================================
// CHART 1 - HORIZONTAL BAR CHART
// =====================================

let portBarChart = null;

const barCanvas = document.getElementById("portBarChart");

if (barCanvas && typeof Chart !== "undefined") {

    portBarChart = new Chart(barCanvas, {

        type: "bar",

        data: {
            labels: [
                "Open Ports",
                "Closed Ports",
                "Filtered Ports"
            ],

            datasets: [{
                label: "Port Count",

                data: [0, 0, 0],

                backgroundColor: portColors,
                hoverBackgroundColor: portColors,
                borderColor: portColors,

                borderWidth: 1,
                borderRadius: 6,

                // Make small values visible
                minBarLength: 12
            }]
        },

        options: {
            indexAxis: "y",

            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    display: false
                },

                tooltip: {
                    callbacks: {
                        label: function(context) {
                            return "Port Count: " +
                                Number(context.raw).toLocaleString();
                        }
                    }
                }
            },

            scales: {

                x: {
                    beginAtZero: true,

                    ticks: {
                        color: "#475569",

                        callback: function(value) {
                            return Number(value).toLocaleString();
                        }
                    },

                    grid: {
                        color: "#e2e8f0"
                    }
                },

                y: {
                    ticks: {
                        color: "#334155"
                    },

                    grid: {
                        display: false
                    }
                }
            }
        }
    });
}


// =====================================
// CHART 2 - SCAN HISTORY LINE CHART
// =====================================

let historyChart = null;

const historyCanvas = document.getElementById("historyChart");

if (historyCanvas && typeof Chart !== "undefined") {

    historyChart = new Chart(historyCanvas, {

        type: "line",

        data: {
            labels: [],

            datasets: [

                {
                    label: "Open Ports",
                    data: [],

                    borderColor: chartColors.open,
                    backgroundColor: "rgba(34,197,94,0.12)",

                    tension: 0.3,
                    fill: false
                },

                {
                    label: "Closed Ports",
                    data: [],

                    borderColor: chartColors.closed,
                    backgroundColor: "rgba(100,116,139,0.12)",

                    tension: 0.3,
                    fill: false
                },

                {
                    label: "Filtered Ports",
                    data: [],

                    borderColor: chartColors.filtered,
                    backgroundColor: "rgba(245,158,11,0.12)",

                    tension: 0.3,
                    fill: false
                }

            ]
        },

        options: {
            responsive: true,
            maintainAspectRatio: false,

            plugins: {
                legend: {
                    position: "bottom",

                    labels: {
                        color: "#334155"
                    }
                }
            },

            scales: {

                y: {
                    beginAtZero: true,

                    ticks: {
                        precision: 0,
                        color: "#475569"
                    },

                    grid: {
                        color: "#e2e8f0"
                    }
                },

                x: {
                    ticks: {
                        color: "#475569"
                    },

                    grid: {
                        display: false
                    }
                }
            }
        }
    });
}


// =====================================
// UPDATE DASHBOARD STATISTICS
// =====================================

function updateDashboard(data) {

    const open = Number(data.open_ports ?? 0);
    const closed = Number(data.closed_ports ?? 0);
    const filtered = Number(data.filtered_ports ?? 0);

    const total = Number(
        data.total_ports ?? (open + closed + filtered)
    );


    // Update statistics cards

    if (totalPorts) {
        totalPorts.textContent = total.toLocaleString();
    }

    if (openPorts) {
        openPorts.textContent = open.toLocaleString();
    }

    if (closedPorts) {
        closedPorts.textContent = closed.toLocaleString();
    }

    if (filteredPorts) {
        filteredPorts.textContent = filtered.toLocaleString();
    }

    if (scanStatus) {
        scanStatus.textContent = "Completed";
    }


    // Update Bar Chart

    if (portBarChart) {

        portBarChart.data.datasets[0].data = [
            open,
            closed,
            filtered
        ];

        portBarChart.update();
    }

}


// =====================================
// DISPLAY SCAN RESULTS
// =====================================

function displayResults(results) {

    if (!resultsBody) return;

    resultsBody.innerHTML = "";

    if (!Array.isArray(results) || results.length === 0) {

        const row = document.createElement("tr");
        const cell = document.createElement("td");

        cell.colSpan = 5;
        cell.textContent = "No port results available.";

        row.appendChild(cell);
        resultsBody.appendChild(row);

        return;
    }


    results.forEach(item => {

        const row = document.createElement("tr");

        const port = item.Port ?? item.port ?? "N/A";

        const service = item.Service ?? item.service ?? "Unknown";

        const protocol = item.Protocol ?? item.protocol ?? "TCP";

        const status = (
            item.Status ??
            item.status ??
            item.state ??
            "Unknown"
        ).toString().toUpperCase();

        const reason = item.Reason ?? item.reason ?? "Unknown";


        const values = [
            port,
            service,
            protocol,
            status,
            reason
        ];


        values.forEach(value => {

            const cell = document.createElement("td");

            cell.textContent = value;

            row.appendChild(cell);

        });


        resultsBody.appendChild(row);

    });

}


// =====================================
// UPDATE HISTORY CHART
// =====================================

function updateHistoryChart(history) {

    if (!historyChart) return;

    if (!Array.isArray(history)) return;

    const recentHistory = history.slice(0, 10).reverse();


    historyChart.data.labels = recentHistory.map((item, index) => {

        return item.scan_time || `Scan ${index + 1}`;

    });


    historyChart.data.datasets[0].data = recentHistory.map(item =>
        Number(item.open_ports ?? 0)
    );

    historyChart.data.datasets[1].data = recentHistory.map(item =>
        Number(item.closed_ports ?? 0)
    );

    historyChart.data.datasets[2].data = recentHistory.map(item =>
        Number(item.filtered_ports ?? 0)
    );


    historyChart.update();

}


// =====================================
// LOAD SCAN HISTORY
// =====================================

async function loadScanHistory() {

    try {

        const response = await fetch("/scan-history");

        if (!response.ok) {
            throw new Error("Unable to load scan history.");
        }

        const history = await response.json();

        if (!historyBody) {
            updateHistoryChart(history);
            return;
        }

        historyBody.innerHTML = "";


        if (!Array.isArray(history) || history.length === 0) {

            const row = document.createElement("tr");
            const cell = document.createElement("td");

            cell.colSpan = 6;
            cell.textContent = "No scan history available.";

            row.appendChild(cell);
            historyBody.appendChild(row);

            updateHistoryChart([]);

            return;
        }


        history.forEach(item => {

            const row = document.createElement("tr");

            const values = [
                item.scan_time,
                item.target,
                item.total_ports,
                item.open_ports,
                item.closed_ports,
                item.filtered_ports
            ];


            values.forEach(value => {

                const cell = document.createElement("td");

                cell.textContent = value ?? 0;

                row.appendChild(cell);

            });


            historyBody.appendChild(row);

        });


        updateHistoryChart(history);

    }

    catch (error) {

        console.error("Scan history error:", error);

    }

}


// =====================================
// START PORT SCAN
// =====================================

if (scanForm) {

    scanForm.addEventListener("submit", async function(event) {

        event.preventDefault();

        const target = targetInput
            ? targetInput.value.trim()
            : "";


        if (!target) {

            if (scanMessage) {
                scanMessage.textContent = "Please enter a target.";
            }

            return;
        }


        if (scanButton) {
            scanButton.disabled = true;
            scanButton.textContent = "SCANNING...";
        }

        if (scanStatus) {
            scanStatus.textContent = "Scanning";
        }

        if (scanMessage) {
            scanMessage.textContent =
                "Scan in progress. Please wait...";
        }


        try {

            const response = await fetch("/scan", {

                method: "POST",

                headers: {
                    "Content-Type": "application/json"
                },

                body: JSON.stringify({
                    target: target
                })

            });


            const data = await response.json();


            if (!response.ok || !data.success) {

                throw new Error(
                    data.message || "Scan failed."
                );

            }


            // Update dashboard data

            updateDashboard(data);

            // Display scan results

            displayResults(data.results);

            // Refresh scan history

            await loadScanHistory();


            if (scanMessage) {
                scanMessage.textContent =
                    data.message || "Scan completed successfully.";
            }

        }

        catch (error) {

            if (scanStatus) {
                scanStatus.textContent = "Error";
            }

            if (scanMessage) {
                scanMessage.textContent = error.message;
            }

            console.error("Scan error:", error);

        }


        finally {

            if (scanButton) {
                scanButton.disabled = false;
                scanButton.textContent = "START SCAN →";
            }

        }

    });

}


// =====================================
// LOAD HISTORY WHEN DASHBOARD OPENS
// =====================================

loadScanHistory();
