const scanForm = document.querySelector("[data-scan-form]");
const loadingOverlay = document.querySelector("[data-loading-overlay]");
const submitButton = document.querySelector("[data-submit-button]");

if (scanForm && loadingOverlay && submitButton) {
    scanForm.addEventListener("submit", () => {
        loadingOverlay.hidden = false;
        submitButton.disabled = true;
        submitButton.textContent = "Scanning...";
    });
}
