// ============================================================================
// SUBSTRATO 203: A TELA INFINITA — Motor Compartilhado (p5.js + Reduced Motion)
// Compartilhado entre Catedral OS v8.7 e v9.8
// ============================================================================

(function (global) {
    'use strict';

    let t = 0;
    const d = 20;
    const w = 200;
    let W = w * 2;
    let systemAlpha = 0.3;

    let isPaused = false;
    let controlsInitialized = false;
    let a11yController = null;

    const config = {
        onInit: null,
        onSetup: null,
        fetchMetrics: null,
        pollIntervalMs: 2000,
    };

    function setAnimationPaused(paused) {
        const targetPaused = Boolean(paused);
        if (a11yController) {
            if (targetPaused) {
                a11yController.pause('api');
            } else {
                a11yController.resume('api');
            }
            return;
        }
        isPaused = targetPaused;
        if (isPaused) {
            if (typeof global.noLoop === 'function') global.noLoop();
        } else {
            if (typeof global.loop === 'function') global.loop();
        }
    }

    function initA11yControls() {
        if (controlsInitialized) return;
        controlsInitialized = true;

        if (global.ArkheDashboardA11y && typeof global.ArkheDashboardA11y.bootstrap === 'function') {
            const controllers = global.ArkheDashboardA11y.bootstrap({
                defaultIntervalMs: config.pollIntervalMs,
                manageP5: true,
                onPoll: function () {
                    if (typeof config.fetchMetrics === 'function') {
                        config.fetchMetrics();
                    }
                },
                onPauseChange: function (paused) {
                    isPaused = Boolean(paused);
                },
            });
            a11yController = controllers[0] || (
                typeof global.ArkheDashboardA11y.getController === 'function'
                    ? global.ArkheDashboardA11y.getController('#a11y-control-bar')
                    : null
            );
            if (a11yController && typeof a11yController.isPaused === 'function') {
                isPaused = a11yController.isPaused();
            }
        }

        if (typeof config.onInit === 'function') {
            config.onInit();
        }
    }

    function bindDomInit() {
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', initA11yControls);
        } else {
            initA11yControls();
        }
    }

    global.setup = function setup() {
        const cnv = global.createCanvas(W = w * 2, W);
        const container = document.getElementById('canvas-container');
        if (container) cnv.parent(container);
        global.colorMode(global.HSB);

        if (a11yController && typeof a11yController.attachP5 === 'function') {
            a11yController.attachP5({
                pause: function () {
                    isPaused = true;
                    if (typeof global.noLoop === 'function') global.noLoop();
                },
                resume: function () {
                    isPaused = false;
                    if (typeof global.loop === 'function') global.loop();
                },
                redraw: function () {
                    if (typeof global.redraw === 'function') global.redraw();
                },
            });
        } else if (isPaused) {
            if (typeof global.noLoop === 'function') global.noLoop();
            if (typeof global.redraw === 'function') global.redraw();
        }

        if (typeof config.onSetup === 'function') {
            config.onSetup();
        }
    };

    global.draw = function draw() {
        // AXIOMA IV: O Tempo Epistêmico
        global.background(w * global.sin(t / 31), 0.1);

        // AXIOMA II: A Flutuação Termodinâmica
        const F = (u) => global.tan(t / 71) * d * (global.int(u / d) % 2 ? -1 : 1);

        global.strokeWeight(d - 2);

        for (let x = 0; x < W; x += d) {
            for (let y = 0; y < W; y += d) {
                // AXIOMA I: A Clareira
                const M = global.mag(x - w, y - w);

                // AXIOMA III: O Gradiente de Coerência
                global.stroke((M / w) * 360, w, w, 0.4);

                // VETO DE ANÚBIS: Clareira encolhe se α alto
                const radiusLimit = w * (1.1 - systemAlpha * 0.5);
                if (M < radiusLimit) {
                    global.point(x + F(y), y + F(x));
                }
            }
        }
        const paused = controller ? controller.isPaused() : isPaused;
        if (!paused) {
            t++;
        }
    };

    global.ClareiraFractal = {
        init(options) {
            if (options && typeof options === 'object') {
                if (typeof options.onInit === 'function') config.onInit = options.onInit;
                if (typeof options.onSetup === 'function') config.onSetup = options.onSetup;
                if (typeof options.fetchMetrics === 'function') config.fetchMetrics = options.fetchMetrics;
                if (typeof options.pollIntervalMs === 'number') config.pollIntervalMs = options.pollIntervalMs;
            }
            bindDomInit();
        },
        setAlpha(alpha) {
            systemAlpha = alpha;
        },
        getAlpha() {
            return systemAlpha;
        },
        getTime() {
            return t;
        },
        isPaused() {
            return controller ? controller.isPaused() : isPaused;
        },
        setAnimationPaused,
        getController() {
            return a11yController;
        },
        announceThresholdAlert(value, rules) {
            const ctrl = a11yController || (
                global.ArkheDashboardA11y && typeof global.ArkheDashboardA11y.getController === 'function'
                    ? global.ArkheDashboardA11y.getController('#a11y-control-bar')
                    : null
            );
            if (!ctrl || typeof ctrl.announceThresholdAlert !== 'function') {
                return false;
            }
            const activeRules = Array.isArray(rules) && rules.length
                ? rules
                : (global.ArkheDashboardA11y && global.ArkheDashboardA11y.ALERT_PRESETS && global.ArkheDashboardA11y.ALERT_PRESETS.alphaCritical) || [];
            return ctrl.announceThresholdAlert(value, activeRules);
        },
    };
})(window);
