/**
 * Passbolt ~ Open source password manager for teams
 * Copyright (c) Passbolt SA (https://www.passbolt.com)
 *
 * Licensed under GNU Affero General Public License version 3 of the or any later version.
 * For full copyright and license information, please see the LICENSE.txt
 * Redistributions of files must retain the above copyright notice.
 *
 * @copyright     Copyright (c) Passbolt SA (https://www.passbolt.com)
 * @license       https://opensource.org/licenses/AGPL-3.0 AGPL License
 * @link          https://www.passbolt.com Passbolt(tm)
 * @since         5.13.0
 */

/**
 * Automation session identity.
 *
 * A "session" is one automation run: the span of automation activity from a source's first
 * authenticated contact (for example a locked-state `extension_status` poll) through to the
 * point it ends. Every audit record written during that span carries the session id, so the
 * operator view groups the whole run together, including the reconnaissance status checks
 * at the start, and including several enrolled sources acting within the same run.
 *
 * Lifecycle (NOT tied to passphrase presence, a locked status check still belongs to the
 * run that is starting):
 *   - touch() , called on every authenticated automation event. Continues the active
 *                session, or starts a fresh one if none is active or the last one went idle.
 *   - clear() , ends the session deterministically.
 *   - idle    , a session with no activity for IDLE_TIMEOUT_MS is considered ended (the
 *                safety net for a crashed run); the next event starts a fresh session rather
 *                than re-using a dead one.
 *
 * Stored in storage.session (same backend + browser-session lifetime as the passphrase
 * cache); never persisted to disk.
 *
 * @since 5.13.0
 */

const SESSION_STORAGE_KEY = "automationSession";
// A run with a short idle gap mid-way stays one session, while genuinely separate runs
// (minutes/hours apart) start fresh.
const IDLE_TIMEOUT_MS = 10 * 60 * 1000; // 10 minutes

class AutomationSessionService {
  /**
   * Return the active session ({ id, startedAt, lastSeenAt }) or null if none is active or
   * the last one has gone idle. Read-only, does not extend or create a session.
   * @returns {Promise<{id: string, startedAt: string, lastSeenAt: string}|null>}
   */
  static async current() {
    const got = await browser.storage.session.get(SESSION_STORAGE_KEY);
    const session = got?.[SESSION_STORAGE_KEY];
    if (!session || typeof session !== "object") {
      return null;
    }
    if (Date.now() - Date.parse(session.lastSeenAt) >= IDLE_TIMEOUT_MS) {
      return null; // gone idle, treat as ended (do not attribute new activity to it)
    }
    return session;
  }

  /**
   * Mark automation activity: continue the active session (refreshing its last-seen time) or
   * start a fresh one if none is active or the last went idle. Returns the live session.
   * @returns {Promise<{id: string, startedAt: string, lastSeenAt: string}>}
   */
  static async touch() {
    const now = Date.now();
    const nowIso = new Date(now).toISOString();
    const active = await AutomationSessionService.current();
    if (active) {
      active.lastSeenAt = nowIso;
      await browser.storage.session.set({ [SESSION_STORAGE_KEY]: active });
      return active;
    }
    const session = { id: crypto.randomUUID(), startedAt: nowIso, lastSeenAt: nowIso };
    await browser.storage.session.set({ [SESSION_STORAGE_KEY]: session });
    return session;
  }

  /**
   * End the current session deterministically.
   * @returns {Promise<void>}
   */
  static async clear() {
    await browser.storage.session.remove(SESSION_STORAGE_KEY);
  }
}

export default AutomationSessionService;
