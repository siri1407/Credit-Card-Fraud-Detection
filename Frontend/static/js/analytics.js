
document.addEventListener("DOMContentLoaded", function () {

    const dataElement = document.getElementById("analytics-data");

    if (!dataElement || typeof Chart === "undefined") {
        console.error("Analytics data or Chart.js not found.");
        return;
    }

    const analyticsData = JSON.parse(dataElement.textContent);

    const fraud = Number(analyticsData.fraud) || 0;
    const genuine = Number(analyticsData.genuine) || 0;

    const trendLabels = analyticsData.trendLabels || [];
    const trendFraud = analyticsData.trendFraud || [];
    const trendGenuine = analyticsData.trendGenuine || [];

    Chart.defaults.color = "#475569";
    Chart.defaults.font.family = "Arial";

    // 1. Doughnut Chart
    new Chart(document.getElementById("fraudChart"), {
        type: "doughnut",
        data: {
            labels: ["Fraud", "Genuine"],
            datasets: [{
                data: [fraud, genuine],
                backgroundColor: ["#d34b52", "#25885c"],
                borderColor: "#0f0c0c",
                borderWidth: 1,
                hoverOffset: 8
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    position: "bottom"
                }
            },
            cutout: "65%"
        }
    });

    // 2. Bar Chart
    new Chart(document.getElementById("distributionChart"), {
        type: "bar",
        data: {
            labels: ["Fraud", "Genuine"],
            datasets: [{
                label: "Transactions",
                data: [fraud, genuine],
                backgroundColor: ["#d34b52", "#25885c"],
                borderRadius: 7,
                barThickness: 55
            }]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            plugins: {
                legend: {
                    display: false
                }
            },
            scales: {
                x: {
                    grid: {
                        display: false
                    }
                },
                y: {
                    beginAtZero: true,
                    grid: {
                        color: "#383838"
                    }
                }
            }
        }
    });

    // 3. Line Chart
    new Chart(document.getElementById("trendChart"), {
        type: "line",
        data: {
            labels: trendLabels,
            datasets: [
                {
                    label: "Fraud Transactions",
                    data: trendFraud,
                    borderColor: "#d34b52",
                    backgroundColor: "#d34b5220",
                    tension: 0.35,
                    fill: false
                },
                {
                    label: "Genuine Transactions",
                    data: trendGenuine,
                    borderColor: "#25885c",
                    backgroundColor: "#25885c20",
                    tension: 0.35,
                    fill: false
                }
            ]
        },
        options: {
            responsive: true,
            maintainAspectRatio: false,
            interaction: {
                intersect: false,
                mode: "index"
            },
            plugins: {
                legend: {
                    position: "bottom"
                }
            },
            scales: {
                x: {
                    grid: {
                        color: "#383838"
                    }
                },
                y: {
                    beginAtZero: true,
                    grid: {
                        color: "#383838"
                    }
                }
            }
        }
    });

});
