
/* =========================================
   DB ACCESS GOVERNANCE - JAVASCRIPT
   ========================================= */

document.addEventListener("DOMContentLoaded", function () {

    // Automatically hide flash messages after 5 seconds.
    const alerts = document.querySelectorAll(".alert");

    alerts.forEach(function (alert) {
        setTimeout(function () {
            alert.style.transition = "opacity 0.5s ease";
            alert.style.opacity = "0";

            setTimeout(function () {
                alert.remove();
            }, 500);

        }, 5000);
    });


    // Confirm before revoking database access.
    const revokeForms = document.querySelectorAll(
        'form[action*="revoke-grant"]'
    );

    revokeForms.forEach(function (form) {
        form.addEventListener("submit", function (event) {

            const confirmed = window.confirm(
                "Are you sure you want to revoke this access grant?"
            );

            if (!confirmed) {
                event.preventDefault();
            }

        });
    });


    // Confirm before expiring temporary access grants.
    const expireForms = document.querySelectorAll(
        'form[action*="expire-grants"]'
    );

    expireForms.forEach(function (form) {
        form.addEventListener("submit", function (event) {

            const confirmed = window.confirm(
                "Do you want to check and expire temporary access grants?"
            );

            if (!confirmed) {
                event.preventDefault();
            }

        });
    });


    // Prevent accidental empty form submissions.
    const forms = document.querySelectorAll("form");

    forms.forEach(function (form) {
        form.addEventListener("submit", function () {

            const submitButton = form.querySelector(
                'button[type="submit"]'
            );

            if (submitButton && !submitButton.disabled) {
                submitButton.dataset.originalText =
                    submitButton.textContent;

                submitButton.disabled = true;
                submitButton.textContent = "Processing...";
            }

        });
    });

});
