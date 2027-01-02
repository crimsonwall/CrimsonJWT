/*
 * Crimson JWT - JWT Analyser for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonjwt;

import com.crimsonwall.crimsonjwt.analysis.JwtCracker;
import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.proxy.ProxyListener;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.ui.CrimsonJwtPanel;
import com.crimsonwall.crimsonjwt.ui.OptionsCrimsonJwtPanel;
import com.crimsonwall.crimsonjwt.ui.PopupMenuAnalyzeJwts;
import java.net.URI;
import java.net.URL;
import java.nio.file.Path;
import java.util.List;
import javax.swing.ImageIcon;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.extension.SessionChangedListener;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.view.AbstractParamPanel;
import org.zaproxy.zap.utils.DisplayUtils;

public final class ExtensionCrimsonJwt extends ExtensionAdaptor implements SessionChangedListener {

    private static final Logger LOGGER = LogManager.getLogger(ExtensionCrimsonJwt.class);

    public static final String NAME = "ExtensionCrimsonJwt";
    protected static final String PREFIX = "crimsonjwt";

    private volatile CrimsonJwtPanel mainPanel;
    private volatile JwtStorage storage;
    private volatile ProxyListener proxyListener;
    private volatile CrimsonJwtParam param;
    private volatile OptionsCrimsonJwtPanel optionsPanel;
    private volatile boolean sessionSeen = false;

    /** Shows if a session change was a save or an open. */
    private final SessionData sessionData = new SessionData();
    private static ImageIcon cachedIcon;

    public ExtensionCrimsonJwt() {
        super(NAME);
        setI18nPrefix(PREFIX);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        CrimsonJwtParam options = getParam();
        extensionHook.addOptionsParamSet(options);

        applyWordlist(options);

        getStorage().load();

        if (hasView()) {
            extensionHook.getHookView().addWorkPanel((AbstractPanel) getMainPanel());
            extensionHook.getHookView().addOptionPanel((AbstractParamPanel) getOptionsPanel());
            extensionHook.getHookMenu().addPopupMenuItem(new PopupMenuAnalyzeJwts(this));
        }

        proxyListener = new ProxyListener(getStorage(), options);
        extensionHook.addHttpSenderListener(proxyListener);
        extensionHook.addOptionsChangedListener(
                optionsParam -> {
                    applyWordlist(getParam());
                    if (storage != null) storage.analyzeAllAsync();
                    if (mainPanel != null) mainPanel.refreshAllViews();
                });
        sessionData.remember(Model.getSingleton().getSession());
        extensionHook.addSessionListener(this);

        LOGGER.info("Crimson JWT extension hooked successfully");
    }

    private void applyWordlist(CrimsonJwtParam options) {
        String path = options.getWordlistPath();
        if (path == null || path.isBlank()) {
            JwtCracker.setExtraSecrets(List.of());
            return;
        }
        try {
            List<String> secrets = JwtCracker.loadWordlist(Path.of(path.trim()));
            JwtCracker.setExtraSecrets(secrets);
            LOGGER.info("Loaded {} extra JWT secret candidates from {}", secrets.size(), path);
        } catch (Exception e) {
            JwtCracker.setExtraSecrets(List.of());
            LOGGER.warn("Could not load JWT wordlist '{}': {}", path, e.getMessage());
        }
    }

    public void analyzeMessage(HttpMessage msg) {
        ProxyListener listener = proxyListener;
        if (listener != null && msg != null) {
            listener.analyzeMessage(msg);
        }
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        super.unload();
        try {
            if (proxyListener != null) {
                proxyListener.shutdown();
            }
            if (storage != null) {
                storage.shutdown();
            }
        } finally {
            // Close the publisher after the threads. A thread must not register it again.
            if (proxyListener != null) {
                proxyListener.closePublishing();
            }
        }
        if (mainPanel != null) {
            mainPanel.cleanup();
        }
        mainPanel = null;
        storage = null;
        proxyListener = null;
        optionsPanel = null;
    }

    @Override
    public String getAuthor() {
        return "Renico Koen / crimsonwall.com";
    }

    @Override
    public String getDescription() {
        return getMessages().getString("crimsonjwt.desc");
    }

    @Override
    public URL getURL() {
        try {
            return URI.create("https://github.com/crimsonwall/crimsonjwt").toURL();
        } catch (Exception e) {
            return null;
        }
    }

    public synchronized CrimsonJwtParam getParam() {
        if (param == null) {
            param = new CrimsonJwtParam();
        }
        return param;
    }

    public synchronized JwtStorage getStorage() {
        if (storage == null) {
            storage = new JwtStorage(getParam());
        }
        return storage;
    }

    public synchronized CrimsonJwtPanel getMainPanel() {
        if (mainPanel == null) {
            mainPanel = new CrimsonJwtPanel(this);
            getStorage().analyzeAllAsync();
        }
        return mainPanel;
    }

    public synchronized OptionsCrimsonJwtPanel getOptionsPanel() {
        if (optionsPanel == null) {
            optionsPanel = new OptionsCrimsonJwtPanel(getParam());
        }
        return optionsPanel;
    }

    public ProxyListener getProxyListener() {
        return proxyListener;
    }

    @Override
    public void sessionChanged(Session session) {
        // A save, also "Save as", is not a change of the session. The tokens stay then.
        if (sessionSeen
                && getParam().isClearOnSessionChange()
                && !sessionData.isSame(session)) {
            getStorage().clear();
        }
        sessionSeen = true;
    }

    @Override
    public void sessionAboutToChange(Session session) {
        if (storage != null) {
            storage.save();
        }
        // ZAP can give null here. Read the session that is open now.
        sessionData.remember(Model.getSingleton().getSession());
    }

    @Override
    public void sessionScopeChanged(Session session) {}

    @Override
    public void sessionModeChanged(Control.Mode mode) {}

    public static synchronized ImageIcon getIcon() {
        if (cachedIcon == null) {
            var resource = ExtensionCrimsonJwt.class.getResource("crimsonjwt-icon.png");
            if (resource != null) {
                cachedIcon =
                        new ImageIcon(DisplayUtils.getScaledIcon(resource).getImage());
            }
        }
        return cachedIcon;
    }
}
