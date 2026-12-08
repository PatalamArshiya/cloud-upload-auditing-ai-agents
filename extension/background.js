console.log("Cloud Upload Security Extension started.");


chrome.webRequest.onBeforeRequest.addListener(

    async (details) => {

        // We only care about direct upload requests
        if (details.method !== "PUT") {
            return;
        }


        console.log("========== UPLOAD REQUEST DETECTED ==========");


        // Convert upload URL into an object
        const url = new URL(details.url);

        const pathParts = url.pathname
            .split("/")
            .filter(Boolean);


        const bucket = pathParts[0] || "Unknown";

        const objectName =
            pathParts.slice(1).join("/") || "Unknown";


        // Collect security metadata
        const securityData = {

            method: details.method,

            host: url.host,

            bucket: bucket,

            object: objectName,

            credentialPresent:
                url.searchParams.has("X-Amz-Credential"),

            credentialTime:
                url.searchParams.get("X-Amz-Date"),

            expirySeconds:
                Number(
                    url.searchParams.get("X-Amz-Expires")
                ) || null,

            signaturePresent:
                url.searchParams.has("X-Amz-Signature")
        };


        // Show collected data
        console.log(
            "========== UPLOAD SECURITY DATA =========="
        );

        console.log(
            "Method:",
            securityData.method
        );

        console.log(
            "Host:",
            securityData.host
        );

        console.log(
            "Bucket:",
            securityData.bucket
        );

        console.log(
            "Object:",
            securityData.object
        );

        console.log(
            "Credential Present:",
            securityData.credentialPresent
        );

        console.log(
            "Credential Time:",
            securityData.credentialTime
        );

        console.log(
            "Expiry:",
            securityData.expirySeconds,
            "seconds"
        );

        console.log(
            "Signature Present:",
            securityData.signaturePresent
        );

        console.log(
            "=========================================="
        );


        // =========================================
        // SEND DATA TO FASTAPI
        // =========================================

        try {

            console.log(
                "Sending security data to FastAPI..."
            );


            const response = await fetch(
                "http://127.0.0.1:8000/security-observation",
                {

                    method: "POST",

                    headers: {
                        "Content-Type": "application/json"
                    },

                    body: JSON.stringify(
                        securityData
                    )
                }
            );


            const result = await response.json();


            console.log(
                "FastAPI response:",
                result
            );


        } catch (error) {

            console.error(
                "FastAPI connection error:",
                error
            );

        }

    },


    {
        urls: [
            "http://localhost:9000/*",
            "http://127.0.0.1:9000/*"
        ]
    }

);