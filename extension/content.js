(() => {

    // Prevent the script from running multiple times
    if (window.__cloudUploadAuditorLoaded) {
        console.log("Cloud Upload Auditor is already running.");
        return;
    }

    window.__cloudUploadAuditorLoaded = true;

    console.log("Cloud Upload Security Auditor: Content script loaded!");


    // Detect file selection
    document.addEventListener("change", (event) => {

        if (event.target.type === "file") {

            const file = event.target.files[0];

            if (file) {

                console.log("========== FILE SELECTED ==========");

                console.log("File Name:", file.name);
                console.log("File Size:", file.size, "bytes");
                console.log("File Type:", file.type);

                console.log("===================================");
            }
        }

    });

})();