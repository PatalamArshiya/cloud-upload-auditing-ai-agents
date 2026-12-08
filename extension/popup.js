document.getElementById("scanButton").addEventListener("click", async () => {

    const status = document.getElementById("status");

    try {

        const [tab] = await chrome.tabs.query({
            active: true,
            currentWindow: true
        });

        if (!tab || !tab.id) {
            status.textContent = "No active tab found.";
            return;
        }


        await chrome.scripting.executeScript({

            target: {
                tabId: tab.id
            },

            func: () => {

                console.log("================================");
                console.log("CLOUD UPLOAD AUDITOR CONNECTED");
                console.log("================================");


                // Listen for upload request information
                chrome.runtime.onMessage.addListener((message) => {

                    if (message.type === "UPLOAD_REQUEST_DETECTED") {

                        console.log("========== CLOUD UPLOAD DETECTED ==========");

                        console.log("Method:", message.method);
                        console.log("Upload URL:", message.url);

                        console.log("===========================================");
                    }

                });


                // Detect selected file
                document.addEventListener("change", (event) => {

                    if (event.target && event.target.type === "file") {

                        const file = event.target.files[0];

                        if (file) {

                            console.log("========== FILE DETECTED ==========");

                            console.log("Name:", file.name);
                            console.log("Size:", file.size, "bytes");
                            console.log("Type:", file.type);

                            console.log("===================================");
                        }
                    }

                });

            }

        });


        status.textContent = "Security scan started.";

    }

    catch (error) {

        console.error("SCAN ERROR:", error);

        status.textContent = "Error: " + error.message;
    }

});