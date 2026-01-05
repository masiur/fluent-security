(function($) {
    'use strict';

    if (typeof flsPasskey === 'undefined') {
        return;
    }

    // Check if WebAuthn is supported
    if (!window.PublicKeyCredential) {
        console.warn('WebAuthn is not supported in this browser');
        return;
    }

    $(document).ready(function() {
        const $passkeyBtn = $('#fls-passkey-login-btn');
        const $errorDiv = $('#fls-passkey-error');

        if ($passkeyBtn.length === 0) {
            return;
        }

        $passkeyBtn.on('click', function() {
            handlePasskeyLogin();
        });

        async function handlePasskeyLogin() {
            $passkeyBtn.prop('disabled', true).text('Authenticating...');
            $errorDiv.hide();

            try {
                // Get login options
                const optionsResponse = await fetch(flsPasskey.restUrl + 'login-options', {
                    method: 'GET',
                    headers: {
                        'X-WP-Nonce': flsPasskey.restNonce
                    }
                });

                if (!optionsResponse.ok) {
                    throw new Error('Failed to get login options');
                }

                const optionsData = await optionsResponse.json();
                
                if (!optionsData.success || !optionsData.data) {
                    throw new Error('Invalid login options');
                }

                const options = optionsData.data;
                const challenge = optionsData.challenge; // Raw challenge for server verification

                // Convert challenge from base64url to Uint8Array
                options.challenge = base64urlToUint8Array(options.challenge);
                
                if (options.allowCredentials && options.allowCredentials.length > 0) {
                    options.allowCredentials = options.allowCredentials.map(cred => ({
                        ...cred,
                        id: base64urlToUint8Array(cred.id)
                    }));
                }

                // Request credential from authenticator
                const credential = await navigator.credentials.get({
                    publicKey: options
                });

                console.log('Credential received:', {
                    rawId: credential.rawId ? 'present' : 'missing',
                    hasResponse: !!credential.response,
                    hasClientDataJSON: !!(credential.response && credential.response.clientDataJSON),
                    hasAuthenticatorData: !!(credential.response && credential.response.authenticatorData),
                    hasSignature: !!(credential.response && credential.response.signature),
                    hasUserHandle: !!(credential.response && credential.response.userHandle)
                });

                // Helper function to convert ArrayBuffer or Uint8Array to Uint8Array
                function ensureUint8Array(data, name) {
                    if (!data) {
                        if (name === 'userHandle') {
                            return null; // userHandle can be null
                        }
                        throw new Error(name + ' is null or undefined');
                    }
                    
                    let result;
                    
                    if (data instanceof Uint8Array) {
                        result = data;
                    } else if (data instanceof ArrayBuffer) {
                        result = new Uint8Array(data);
                    } else if (Array.isArray(data) || (typeof data === 'object' && 'length' in data)) {
                        result = new Uint8Array(data);
                    } else {
                        throw new Error(name + ' must be a Uint8Array or ArrayBuffer, got: ' + (typeof data) + ' ' + (data.constructor ? data.constructor.name : 'unknown'));
                    }
                    
                    // Validate result is not empty (except for userHandle)
                    if (name !== 'userHandle' && (!result || result.length === 0)) {
                        throw new Error(name + ' is empty after conversion');
                    }
                    
                    return result;
                }

                // Convert credential data
                let rawIdBase64url, clientDataJSONBase64url, authenticatorDataBase64url, signatureBase64url, userHandleBase64url;

                console.log('Converting credential data...');
                console.log('credential.rawId:', credential.rawId ? (credential.rawId.constructor.name + ', length: ' + credential.rawId.length) : 'missing');
                console.log('credential.response.clientDataJSON:', credential.response.clientDataJSON ? (credential.response.clientDataJSON.constructor.name + ', length: ' + credential.response.clientDataJSON.length) : 'missing');
                console.log('credential.response.authenticatorData:', credential.response.authenticatorData ? (credential.response.authenticatorData.constructor.name + ', length: ' + credential.response.authenticatorData.length) : 'missing');
                console.log('credential.response.signature:', credential.response.signature ? (credential.response.signature.constructor.name + ', length: ' + credential.response.signature.length) : 'missing');

                try {
                    const rawIdArray = ensureUint8Array(credential.rawId, 'rawId');
                    console.log('rawIdArray:', rawIdArray ? ('Uint8Array, length: ' + rawIdArray.length) : 'null');
                    rawIdBase64url = uint8ArrayToBase64url(rawIdArray);
                    console.log('rawIdBase64url:', rawIdBase64url ? ('present, length: ' + rawIdBase64url.length) : 'empty');
                } catch (e) {
                    console.error('Error converting rawId:', e, 'credential.rawId:', credential.rawId);
                    throw new Error('Failed to convert rawId: ' + e.message);
                }

                try {
                    const clientDataJSONArray = ensureUint8Array(credential.response.clientDataJSON, 'clientDataJSON');
                    console.log('clientDataJSONArray:', clientDataJSONArray ? ('Uint8Array, length: ' + clientDataJSONArray.length) : 'null');
                    clientDataJSONBase64url = uint8ArrayToBase64url(clientDataJSONArray);
                    console.log('clientDataJSONBase64url:', clientDataJSONBase64url ? ('present, length: ' + clientDataJSONBase64url.length) : 'empty');
                } catch (e) {
                    console.error('Error converting clientDataJSON:', e, 'clientDataJSON:', credential.response.clientDataJSON);
                    throw new Error('Failed to convert clientDataJSON: ' + e.message);
                }

                try {
                    const authenticatorDataArray = ensureUint8Array(credential.response.authenticatorData, 'authenticatorData');
                    console.log('authenticatorDataArray:', authenticatorDataArray ? ('Uint8Array, length: ' + authenticatorDataArray.length) : 'null');
                    authenticatorDataBase64url = uint8ArrayToBase64url(authenticatorDataArray);
                    console.log('authenticatorDataBase64url:', authenticatorDataBase64url ? ('present, length: ' + authenticatorDataBase64url.length) : 'empty');
                } catch (e) {
                    console.error('Error converting authenticatorData:', e, 'authenticatorData:', credential.response.authenticatorData);
                    throw new Error('Failed to convert authenticatorData: ' + e.message);
                }

                try {
                    const signatureArray = ensureUint8Array(credential.response.signature, 'signature');
                    console.log('signatureArray:', signatureArray ? ('Uint8Array, length: ' + signatureArray.length) : 'null');
                    signatureBase64url = uint8ArrayToBase64url(signatureArray);
                    console.log('signatureBase64url:', signatureBase64url ? ('present, length: ' + signatureBase64url.length) : 'empty');
                } catch (e) {
                    console.error('Error converting signature:', e, 'signature:', credential.response.signature);
                    throw new Error('Failed to convert signature: ' + e.message);
                }

                if (credential.response.userHandle) {
                    try {
                        const userHandleArray = ensureUint8Array(credential.response.userHandle, 'userHandle');
                        userHandleBase64url = uint8ArrayToBase64url(userHandleArray);
                    } catch (e) {
                        console.error('Error converting userHandle:', e);
                        // userHandle is optional, so we can continue without it
                        userHandleBase64url = null;
                    }
                }

                // Validate required fields
                if (!rawIdBase64url || !clientDataJSONBase64url || !authenticatorDataBase64url || !signatureBase64url) {
                    throw new Error('Missing required authentication data');
                }

                // Prepare data for verification
                const loginData = {
                    rawId: rawIdBase64url,
                    response: {
                        clientDataJSON: clientDataJSONBase64url,
                        authenticatorData: authenticatorDataBase64url,
                        signature: signatureBase64url,
                        userHandle: userHandleBase64url
                    },
                    challenge: challenge
                };

                console.log('Sending login data:', {
                    rawId: rawIdBase64url ? 'present (' + rawIdBase64url.length + ' chars)' : 'missing',
                    response: {
                        clientDataJSON: clientDataJSONBase64url ? 'present (' + clientDataJSONBase64url.length + ' chars)' : 'missing',
                        authenticatorData: authenticatorDataBase64url ? 'present (' + authenticatorDataBase64url.length + ' chars)' : 'missing',
                        signature: signatureBase64url ? 'present (' + signatureBase64url.length + ' chars)' : 'missing',
                        userHandle: userHandleBase64url ? 'present (' + userHandleBase64url.length + ' chars)' : 'null'
                    },
                    challenge: challenge ? 'present (' + challenge.length + ' chars)' : 'missing'
                });

                // Validate all fields before sending
                if (!rawIdBase64url || rawIdBase64url.length === 0) {
                    throw new Error('rawId is missing or empty');
                }
                if (!clientDataJSONBase64url || clientDataJSONBase64url.length === 0) {
                    throw new Error('clientDataJSON is missing or empty');
                }
                if (!authenticatorDataBase64url || authenticatorDataBase64url.length === 0) {
                    throw new Error('authenticatorData is missing or empty');
                }
                if (!signatureBase64url || signatureBase64url.length === 0) {
                    throw new Error('signature is missing or empty');
                }
                if (!challenge || challenge.length === 0) {
                    throw new Error('challenge is missing or empty');
                }

                const requestBody = JSON.stringify(loginData);
                console.log('Request body length:', requestBody.length);
                console.log('Request body preview:', requestBody.substring(0, 200) + '...');

                // Send to server for verification
                const loginResponse = await fetch(flsPasskey.restUrl + 'login', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-WP-Nonce': flsPasskey.restNonce
                    },
                    body: requestBody
                });

                if (!loginResponse.ok) {
                    const errorData = await loginResponse.json().catch(() => ({}));
                    const errorMessage = errorData.message || (errorData.details ? JSON.stringify(errorData.details) : 'Login failed');
                    console.error('Login failed:', errorData);
                    throw new Error(errorMessage);
                }

                const loginResult = await loginResponse.json();

                if (!loginResult.success) {
                    const errorMessage = loginResult.message || loginResult.details || flsPasskey.i18n.login_failed;
                    console.error('Login result error:', loginResult);
                    throw new Error(errorMessage);
                }

                // Redirect on success
                if (loginResult.redirect_url) {
                    window.location.href = loginResult.redirect_url;
                } else {
                    window.location.reload();
                }

            } catch (error) {
                console.error('Passkey login error:', error);
                
                let errorMessage = flsPasskey.i18n.login_failed;
                
                if (error instanceof DOMException) {
                    if (error.name === 'NotAllowedError') {
                        errorMessage = flsPasskey.i18n.login_failed;
                    } else if (error.name === 'AbortError') {
                        errorMessage = flsPasskey.i18n.cancelled;
                    }
                } else if (error.message) {
                    errorMessage = error.message;
                }

                $errorDiv.text(errorMessage).show();
                $passkeyBtn.prop('disabled', false).text('Login with Passkey');
            }
        }

        // Helper functions
        function base64urlToUint8Array(base64url) {
            // Convert base64url to base64
            let base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
            // Add padding if needed
            while (base64.length % 4) {
                base64 += '=';
            }
            const binary = atob(base64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes;
        }

        function uint8ArrayToBase64url(uint8Array) {
            if (!uint8Array || !(uint8Array instanceof Uint8Array)) {
                throw new Error('Input must be a Uint8Array');
            }
            if (uint8Array.length === 0) {
                throw new Error('Uint8Array is empty');
            }
            
            let binary = '';
            try {
                for (let i = 0; i < uint8Array.length; i++) {
                    binary += String.fromCharCode(uint8Array[i]);
                }
            } catch (e) {
                throw new Error('Failed to convert Uint8Array to binary string: ' + e.message);
            }
            
            if (!binary) {
                throw new Error('Binary string is empty after conversion');
            }
            
            let base64;
            try {
                base64 = btoa(binary);
            } catch (e) {
                throw new Error('Failed to convert binary to base64: ' + e.message);
            }
            
            if (!base64 || base64.length === 0) {
                throw new Error('Base64 conversion resulted in empty string');
            }
            
            // Convert to base64url
            const base64url = base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=/g, '');
            
            if (!base64url || base64url.length === 0) {
                throw new Error('Base64url conversion resulted in empty string');
            }
            
            return base64url;
        }
    });

})(jQuery);

