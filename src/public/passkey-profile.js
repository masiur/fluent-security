(function($) {
    'use strict';

    if (typeof flsPasskeyProfile === 'undefined') {
        return;
    }

    // Check if WebAuthn is supported
    if (!window.PublicKeyCredential) {
        $('#fls-passkey-profile-container').html('<p class="description" style="color: #d63638;">' + 
            'WebAuthn is not supported in this browser.</p>');
        return;
    }

    $(document).ready(function() {
        const $container = $('#fls-passkey-profile-container');
        const $addBtn = $('#fls-add-passkey-btn');
        const $errorDiv = $('#fls-passkey-error');
        const $successDiv = $('#fls-passkey-success');
        const $listDiv = $('#fls-passkey-list');

        // Load passkeys on page load
        loadPasskeys();

        $addBtn.on('click', function() {
            handleAddPasskey();
        });

        async function handleAddPasskey() {
            $addBtn.prop('disabled', true);
            $addBtn.html('<span class="spinner is-active" style="float: none; margin: 0;"></span> ' + 
                flsPasskeyProfile.i18n.adding);
            $errorDiv.hide();
            $successDiv.hide();

            try {
                // Prompt for passkey name
                const securityKeyName = prompt(flsPasskeyProfile.i18n.enter_name);
                if (!securityKeyName || securityKeyName.trim() === '') {
                    $addBtn.prop('disabled', false).html('<span class="dashicons dashicons-plus" style="vertical-align: middle;"></span> ' + 
                        flsPasskeyProfile.i18n.add_passkey);
                    return;
                }

                // Get registration options
                const optionsResponse = await fetch(
                    flsPasskeyProfile.restUrl + 'registration-options?user_id=' + flsPasskeyProfile.userId,
                    {
                        method: 'GET',
                        headers: {
                            'X-WP-Nonce': flsPasskeyProfile.restNonce
                        }
                    }
                );

                if (!optionsResponse.ok) {
                    throw new Error('Failed to get registration options');
                }

                const optionsData = await optionsResponse.json();
                
                console.log('Registration options response:', {
                    success: optionsData.success,
                    hasData: !!optionsData.data,
                    hasChallenge: !!optionsData.challenge,
                    challengeType: typeof optionsData.challenge,
                    challengeLength: optionsData.challenge ? optionsData.challenge.length : 0
                });
                
                if (!optionsData.success || !optionsData.data) {
                    throw new Error('Invalid registration options');
                }

                if (!optionsData.challenge) {
                    throw new Error('Challenge is missing from server response');
                }

                const options = optionsData.data;
                const challenge = optionsData.challenge;

                console.log('Registration options received:', options);
                console.log('Challenge received:', challenge ? challenge.substring(0, 50) + '...' : 'missing');

                // Convert challenge from base64url to Uint8Array
                try {
                    options.challenge = base64urlToUint8Array(options.challenge);
                } catch (e) {
                    console.error('Error converting challenge:', e);
                    throw new Error('Failed to process challenge: ' + e.message);
                }
                
                // Convert user ID - it comes as base64 from server, convert directly to Uint8Array
                try {
                    options.user.id = base64ToUint8Array(options.user.id);
                } catch (e) {
                    console.error('Error converting user ID:', e, 'User ID string:', options.user.id);
                    throw new Error('Failed to process user ID: ' + e.message);
                }

                // Convert excludeCredentials IDs - they come as base64url from server
                if (options.excludeCredentials && options.excludeCredentials.length > 0) {
                    options.excludeCredentials = options.excludeCredentials.map(cred => {
                        try {
                            return {
                                ...cred,
                                id: base64urlToUint8Array(cred.id)
                            };
                        } catch (e) {
                            console.error('Error converting credential ID:', e, cred.id);
                            return null;
                        }
                    }).filter(cred => cred !== null);
                }

                console.log('Calling navigator.credentials.create with options:', {
                    ...options,
                    challenge: '[Uint8Array]',
                    user: { ...options.user, id: '[Uint8Array]' },
                    excludeCredentials: options.excludeCredentials ? options.excludeCredentials.map(c => ({ ...c, id: '[Uint8Array]' })) : null
                });

                // Create credential
                const credential = await navigator.credentials.create({
                    publicKey: options
                });

                console.log('Credential created successfully');
                console.log('Credential object:', {
                    rawId: credential.rawId ? 'present' : 'missing',
                    hasResponse: !!credential.response,
                    hasClientDataJSON: !!(credential.response && credential.response.clientDataJSON),
                    hasAttestationObject: !!(credential.response && credential.response.attestationObject),
                    responseKeys: credential.response ? Object.keys(credential.response) : []
                });

                // Validate credential structure
                if (!credential || !credential.rawId) {
                    throw new Error('Invalid credential: rawId is missing');
                }
                if (!credential.response) {
                    throw new Error('Invalid credential: response is missing');
                }
                if (!credential.response.clientDataJSON) {
                    throw new Error('Invalid credential: clientDataJSON is missing');
                }
                if (!credential.response.attestationObject) {
                    throw new Error('Invalid credential: attestationObject is missing');
                }

                // Prepare data for registration
                // Challenge is the raw challenge string from server (base64 encoded)
                if (!challenge) {
                    console.error('Challenge is missing from optionsData');
                    throw new Error('Challenge is missing from server response');
                }

                // Helper function to convert ArrayBuffer or Uint8Array to Uint8Array
                function ensureUint8Array(data, name) {
                    if (!data) {
                        throw new Error(name + ' is null or undefined');
                    }
                    
                    if (data instanceof Uint8Array) {
                        return data;
                    }
                    
                    if (data instanceof ArrayBuffer) {
                        return new Uint8Array(data);
                    }
                    
                    // Try to convert if it's an array-like object
                    if (Array.isArray(data) || (typeof data === 'object' && 'length' in data)) {
                        return new Uint8Array(data);
                    }
                    
                    throw new Error(name + ' must be a Uint8Array or ArrayBuffer, got: ' + (typeof data) + ' ' + (data.constructor ? data.constructor.name : 'unknown'));
                }

                // Log credential structure for debugging
                console.log('Credential rawId type:', credential.rawId ? credential.rawId.constructor.name : 'undefined');
                console.log('Credential rawId is Uint8Array:', credential.rawId instanceof Uint8Array);
                console.log('Credential rawId is ArrayBuffer:', credential.rawId instanceof ArrayBuffer);
                console.log('Credential response.clientDataJSON type:', credential.response.clientDataJSON ? credential.response.clientDataJSON.constructor.name : 'undefined');
                console.log('Credential response.attestationObject type:', credential.response.attestationObject ? credential.response.attestationObject.constructor.name : 'undefined');

                let rawIdBase64url, clientDataJSONBase64url, attestationObjectBase64url;
                
                try {
                    // Convert to Uint8Array if needed (handles both Uint8Array and ArrayBuffer)
                    const rawIdArray = ensureUint8Array(credential.rawId, 'rawId');
                    rawIdBase64url = uint8ArrayToBase64url(rawIdArray);
                    if (!rawIdBase64url || rawIdBase64url.length === 0) {
                        throw new Error('rawId conversion resulted in empty string');
                    }
                    console.log('rawId converted successfully, length:', rawIdBase64url.length);
                } catch (e) {
                    console.error('Error converting rawId:', e, 'rawId:', credential.rawId);
                    throw new Error('Failed to convert rawId: ' + e.message);
                }

                try {
                    const clientDataJSONArray = ensureUint8Array(credential.response.clientDataJSON, 'clientDataJSON');
                    clientDataJSONBase64url = uint8ArrayToBase64url(clientDataJSONArray);
                    if (!clientDataJSONBase64url || clientDataJSONBase64url.length === 0) {
                        throw new Error('clientDataJSON conversion resulted in empty string');
                    }
                    console.log('clientDataJSON converted successfully, length:', clientDataJSONBase64url.length);
                } catch (e) {
                    console.error('Error converting clientDataJSON:', e);
                    throw new Error('Failed to convert clientDataJSON: ' + e.message);
                }

                try {
                    const attestationObjectArray = ensureUint8Array(credential.response.attestationObject, 'attestationObject');
                    attestationObjectBase64url = uint8ArrayToBase64url(attestationObjectArray);
                    if (!attestationObjectBase64url || attestationObjectBase64url.length === 0) {
                        throw new Error('attestationObject conversion resulted in empty string');
                    }
                    console.log('attestationObject converted successfully, length:', attestationObjectBase64url.length);
                } catch (e) {
                    console.error('Error converting attestationObject:', e);
                    throw new Error('Failed to convert attestationObject: ' + e.message);
                }

                console.log('Converted data:', {
                    rawId: rawIdBase64url ? 'present (' + rawIdBase64url.length + ' chars)' : 'missing',
                    clientDataJSON: clientDataJSONBase64url ? 'present (' + clientDataJSONBase64url.length + ' chars)' : 'missing',
                    attestationObject: attestationObjectBase64url ? 'present (' + attestationObjectBase64url.length + ' chars)' : 'missing',
                    challenge: challenge ? 'present (' + challenge.length + ' chars)' : 'missing'
                });

                // Final validation before creating registerData
                if (!rawIdBase64url || rawIdBase64url.length === 0) {
                    console.error('rawIdBase64url is empty:', rawIdBase64url);
                    throw new Error('rawId conversion failed - result is empty');
                }
                if (!clientDataJSONBase64url || clientDataJSONBase64url.length === 0) {
                    console.error('clientDataJSONBase64url is empty:', clientDataJSONBase64url);
                    throw new Error('clientDataJSON conversion failed - result is empty');
                }
                if (!attestationObjectBase64url || attestationObjectBase64url.length === 0) {
                    console.error('attestationObjectBase64url is empty:', attestationObjectBase64url);
                    throw new Error('attestationObject conversion failed - result is empty');
                }
                if (!challenge || challenge.length === 0) {
                    console.error('challenge is empty:', challenge);
                    throw new Error('challenge is missing or empty');
                }
                if (!securityKeyName || securityKeyName.trim().length === 0) {
                    console.error('securityKeyName is empty:', securityKeyName);
                    throw new Error('security_key_name is missing or empty');
                }

                const registerData = {
                    user_id: flsPasskeyProfile.userId,
                    rawId: rawIdBase64url,
                    response: {
                        clientDataJSON: clientDataJSONBase64url,
                        attestationObject: attestationObjectBase64url,
                    },
                    challenge: challenge, // Challenge is already base64 encoded from server
                    security_key_name: securityKeyName.trim()
                };

                console.log('Register data prepared successfully:', {
                    user_id: registerData.user_id,
                    rawId_length: registerData.rawId ? registerData.rawId.length : 0,
                    clientDataJSON_length: registerData.response.clientDataJSON ? registerData.response.clientDataJSON.length : 0,
                    attestationObject_length: registerData.response.attestationObject ? registerData.response.attestationObject.length : 0,
                    challenge_length: registerData.challenge ? registerData.challenge.length : 0,
                    security_key_name: registerData.security_key_name
                });

                console.log('Sending registration data:', {
                    user_id: registerData.user_id,
                    rawId: '[base64url]',
                    response: {
                        clientDataJSON: '[base64url]',
                        attestationObject: '[base64url]'
                    },
                    challenge: registerData.challenge.substring(0, 20) + '...',
                    security_key_name: registerData.security_key_name
                });

                // Send to server
                const registerResponse = await fetch(flsPasskeyProfile.restUrl + 'register', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-WP-Nonce': flsPasskeyProfile.restNonce
                    },
                    body: JSON.stringify(registerData)
                });

                if (!registerResponse.ok) {
                    const errorData = await registerResponse.json().catch(() => ({}));
                    const errorMessage = errorData.message || (errorData.details ? JSON.stringify(errorData.details) : 'Registration failed');
                    console.error('Registration failed:', errorData);
                    throw new Error(errorMessage);
                }

                const registerResult = await registerResponse.json();

                if (!registerResult.success) {
                    const errorMessage = registerResult.message || registerResult.details || flsPasskeyProfile.i18n.error_occurred;
                    console.error('Registration result error:', registerResult);
                    throw new Error(errorMessage);
                }

                // Show success and reload list
                showSuccess(flsPasskeyProfile.i18n.passkey_added);
                loadPasskeys();

            } catch (error) {
                console.error('Passkey registration error:', error);
                
                let errorMessage = flsPasskeyProfile.i18n.error_occurred;
                
                if (error instanceof DOMException) {
                    if (error.name === 'NotAllowedError') {
                        errorMessage = 'Registration was cancelled or not allowed.';
                    } else if (error.name === 'InvalidStateError') {
                        errorMessage = 'This passkey is already registered.';
                    } else if (error.name === 'AbortError') {
                        errorMessage = 'Registration was cancelled.';
                    }
                } else if (error.message) {
                    errorMessage = error.message;
                }

                showError(errorMessage);
            } finally {
                $addBtn.prop('disabled', false).html('<span class="dashicons dashicons-plus" style="vertical-align: middle;"></span> ' + 
                    flsPasskeyProfile.i18n.add_passkey);
            }
        }

        async function loadPasskeys() {
            try {
                const response = await fetch(
                    flsPasskeyProfile.restUrl + 'list?user_id=' + flsPasskeyProfile.userId,
                    {
                        method: 'GET',
                        headers: {
                            'X-WP-Nonce': flsPasskeyProfile.restNonce
                        }
                    }
                );

                const result = await response.json();

                if (!result.success) {
                    throw new Error(result.message || 'Failed to load passkeys');
                }

                renderPasskeys(result.data);

            } catch (error) {
                console.error('Error loading passkeys:', error);
                $listDiv.html('<p class="description" style="color: #d63638;">' + 
                    flsPasskeyProfile.i18n.error_occurred + '</p>');
            }
        }

        function renderPasskeys(passkeys) {
            if (!passkeys || passkeys.length === 0) {
                $listDiv.html('<p class="description">' + flsPasskeyProfile.i18n.no_passkeys + '</p>');
                return;
            }

            let html = '<table class="wp-list-table widefat fixed striped">';
            html += '<thead><tr>';
            html += '<th>' + flsPasskeyProfile.i18n.passkey_name + '</th>';
            html += '<th>' + flsPasskeyProfile.i18n.status + '</th>';
            html += '<th>' + flsPasskeyProfile.i18n.created + '</th>';
            html += '<th>' + flsPasskeyProfile.i18n.last_used + '</th>';
            html += '<th style="width: 120px;">' + 'Actions' + '</th>';
            html += '</tr></thead><tbody>';

            passkeys.forEach(function(passkey) {
                const createdDate = passkey.created_at ? new Date(passkey.created_at).toLocaleDateString() : '-';
                const lastUsed = passkey.last_used_at ? new Date(passkey.last_used_at).toLocaleDateString() : flsPasskeyProfile.i18n.never;
                const status = passkey.is_active ? 
                    '<span style="color: #00a32a;">' + flsPasskeyProfile.i18n.active + '</span>' : 
                    '<span style="color: #d63638;">' + flsPasskeyProfile.i18n.inactive + '</span>';

                html += '<tr>';
                html += '<td><strong>' + escapeHtml(passkey.name) + '</strong></td>';
                html += '<td>' + status + '</td>';
                html += '<td>' + createdDate + '</td>';
                html += '<td>' + lastUsed + '</td>';
                html += '<td>';
                
                if (flsPasskeyProfile.isOwner) {
                    html += '<button type="button" class="button button-small toggle-passkey" data-id="' + passkey.id + '" data-active="' + (passkey.is_active ? '0' : '1') + '">';
                    html += passkey.is_active ? flsPasskeyProfile.i18n.deactivate : flsPasskeyProfile.i18n.activate;
                    html += '</button> ';
                    html += '<button type="button" class="button button-small delete-passkey" data-id="' + passkey.id + '" style="color: #b32d2e;">';
                    html += flsPasskeyProfile.i18n.delete;
                    html += '</button>';
                }
                
                html += '</td>';
                html += '</tr>';
            });

            html += '</tbody></table>';

            $listDiv.html(html);

            // Bind event handlers
            $('.delete-passkey').on('click', function() {
                const passkeyId = $(this).data('id');
                if (confirm('Are you sure you want to delete this passkey?')) {
                    deletePasskey(passkeyId);
                }
            });

            $('.toggle-passkey').on('click', function() {
                const passkeyId = $(this).data('id');
                const isActive = $(this).data('active') === '1';
                togglePasskey(passkeyId, isActive);
            });
        }

        async function deletePasskey(passkeyId) {
            const $btn = $('.delete-passkey[data-id="' + passkeyId + '"]');
            const originalText = $btn.text();
            $btn.prop('disabled', true).text(flsPasskeyProfile.i18n.deleting);

            try {
                const response = await fetch(flsPasskeyProfile.restUrl + 'delete', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-WP-Nonce': flsPasskeyProfile.restNonce
                    },
                    body: JSON.stringify({
                        id: passkeyId,
                        user_id: flsPasskeyProfile.userId
                    })
                });

                const result = await response.json();

                if (!result.success) {
                    throw new Error(result.message || flsPasskeyProfile.i18n.error_occurred);
                }

                showSuccess(flsPasskeyProfile.i18n.passkey_deleted);
                loadPasskeys();

            } catch (error) {
                showError(error.message || flsPasskeyProfile.i18n.error_occurred);
                $btn.prop('disabled', false).text(originalText);
            }
        }

        async function togglePasskey(passkeyId, isActive) {
            try {
                const response = await fetch(flsPasskeyProfile.restUrl + 'toggle', {
                    method: 'POST',
                    headers: {
                        'Content-Type': 'application/json',
                        'X-WP-Nonce': flsPasskeyProfile.restNonce
                    },
                    body: JSON.stringify({
                        id: passkeyId,
                        user_id: flsPasskeyProfile.userId,
                        is_active: isActive
                    })
                });

                const result = await response.json();

                if (!result.success) {
                    throw new Error(result.message || flsPasskeyProfile.i18n.error_occurred);
                }

                showSuccess(flsPasskeyProfile.i18n.passkey_updated);
                loadPasskeys();

            } catch (error) {
                showError(error.message || flsPasskeyProfile.i18n.error_occurred);
            }
        }

        function showError(message) {
            $errorDiv.find('p').text(message);
            $errorDiv.show();
            $successDiv.hide();
        }

        function showSuccess(message) {
            $successDiv.find('p').text(message);
            $successDiv.show();
            $errorDiv.hide();
            setTimeout(function() {
                $successDiv.fadeOut();
            }, 3000);
        }

        // Helper functions
        function base64urlToUint8Array(base64url) {
            try {
                let base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
                while (base64.length % 4) {
                    base64 += '=';
                }
                const binary = atob(base64);
                const bytes = new Uint8Array(binary.length);
                for (let i = 0; i < binary.length; i++) {
                    bytes[i] = binary.charCodeAt(i);
                }
                return bytes;
            } catch (e) {
                console.error('Error in base64urlToUint8Array:', e, 'Input:', base64url);
                throw new Error('Invalid base64url encoding: ' + e.message);
            }
        }

        function base64ToUint8Array(base64) {
            try {
                // Ensure proper padding
                let paddedBase64 = base64;
                while (paddedBase64.length % 4) {
                    paddedBase64 += '=';
                }
                const binary = atob(paddedBase64);
                const bytes = new Uint8Array(binary.length);
                for (let i = 0; i < binary.length; i++) {
                    bytes[i] = binary.charCodeAt(i);
                }
                return bytes;
            } catch (e) {
                console.error('Error in base64ToUint8Array:', e, 'Input:', base64);
                throw new Error('Invalid base64 encoding: ' + e.message);
            }
        }

        function uint8ArrayToBase64url(uint8Array) {
            if (!uint8Array) {
                throw new Error('uint8Array is null or undefined');
            }
            if (!(uint8Array instanceof Uint8Array)) {
                throw new Error('Input must be a Uint8Array, got: ' + (typeof uint8Array) + ' ' + (uint8Array.constructor ? uint8Array.constructor.name : 'unknown'));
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

        function escapeHtml(text) {
            const map = {
                '&': '&amp;',
                '<': '&lt;',
                '>': '&gt;',
                '"': '&quot;',
                "'": '&#039;'
            };
            return text.replace(/[&<>"']/g, function(m) { return map[m]; });
        }
    });

})(jQuery);

