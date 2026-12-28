
document.addEventListener("DOMContentLoaded", function () {
    const alerts = document.querySelectorAll(".flash");

    alerts.forEach(function (alert) {
        setTimeout(function () {
            alert.style.opacity = "0.7";
        }, 4000);
    });
});
