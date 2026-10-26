
/* EMPLOYEE LOGIN */

const loginForm = document.getElementById("loginForm");

if (loginForm) {
    loginForm.addEventListener("submit", function(event) {
        event.preventDefault();

        const employeeId =
            document.getElementById("employeeId").value.trim();

        const password =
            document.getElementById("password").value;

        const message =
            document.getElementById("loginMessage");

        // Temporary credentials for UI demonstration only
        if (
            employeeId === "EMP001" &&
            password === "demo123"
        ) {
            // Save demo employee name for the next page
            sessionStorage.setItem("employeeName", employeeId);

            message.style.color = "green";
            message.textContent = "Login successful! Opening agent...";

            setTimeout(function() {
                window.location.href = "employee.html";
            }, 500);

        } else {
            message.style.color = "red";
            message.textContent =
                "Invalid demo Employee ID or password.";
        }
    });
}


/* EMPLOYEE DASHBOARD */

function showSection(sectionId, button) {
    document.querySelectorAll(".agent-section")
        .forEach(function(section) {
            section.style.display = "none";
        });

    const selectedSection =
        document.getElementById(sectionId);

    if (selectedSection) {
        selectedSection.style.display = "block";
    }

    document.querySelectorAll(".nav-item")
        .forEach(function(item) {
            item.classList.remove("active");
        });

    if (button) {
        button.classList.add("active");
    }
}


/* DISPLAY EMPLOYEE NAME */

const employeeNameElement =
    document.getElementById("employeeName");

if (employeeNameElement) {
    employeeNameElement.textContent =
        sessionStorage.getItem("employeeName") || "EMP001";
}


/* OPEN FILE SCAN PAGE */

function openFileScan() {
    window.location.href = "file-scan.html";
}


/* LOGOUT */

function logout() {
    sessionStorage.removeItem("employeeName");

    window.location.href = "login.html";
}
function logout() {
    window.location.href = "login.html";
}