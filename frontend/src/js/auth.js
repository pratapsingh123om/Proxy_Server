import { createClient } from '@supabase/supabase-js';

import { createGuestSession, getAuthConfig } from './api.js';

let client = null;

export async function initializeAuth(onSessionChange) {
    const config = await getAuthConfig();
    if (!config.configured) {
        return {
            configured: false,
            guestEnabled: Boolean(config.guest_enabled),
            session: null,
        };
    }

    client = createClient(config.supabase_url, config.supabase_publishable_key, {
        auth: {
            flowType: 'pkce',
            persistSession: true,
            autoRefreshToken: true,
            detectSessionInUrl: true,
        },
    });
    client.auth.onAuthStateChange((_event, session) => {
        queueMicrotask(() => onSessionChange(session));
    });
    const { data, error } = await client.auth.getSession();
    if (error) throw error;
    return {
        configured: true,
        guestEnabled: Boolean(config.guest_enabled),
        session: data.session,
    };
}

export async function signInWithGoogle() {
    if (!client) throw new Error('Supabase authentication is not configured.');
    const { error } = await client.auth.signInWithOAuth({
        provider: 'google',
        options: { redirectTo: window.location.origin },
    });
    if (error) throw error;
}

export async function signInAsGuest() {
    const result = await createGuestSession();
    return {
        access_token: result.token,
        expires_at: result.expires_at,
        is_local_guest: true,
    };
}

export async function signOut() {
    if (!client) return;
    const { error } = await client.auth.signOut();
    if (error) throw error;
}
