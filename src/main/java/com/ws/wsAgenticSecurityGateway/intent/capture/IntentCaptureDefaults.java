package com.ws.wsAgenticSecurityGateway.intent.capture;

/**
 * Default settings for capture (intent-authZ MVP, piece 4). Every one can be changed under
 * {@code ws.gateway.intent.capture.*}.
 */
public final class IntentCaptureDefaults {

    private IntentCaptureDefaults() {
    }

    /** The local model server (llama-server), on this machine only. */
    public static final String URL = "http://127.0.0.1:9931";

    /** The id the model server is started with ({@code --alias}). */
    public static final String MODEL_ID = "qwen3.5-4b-q4km";

    /**
     * SHA-256 (hex, as {@code shasum -a 256} prints it) of the pinned model file:
     * ggml-org/Qwen3.5-4B-GGUF at commit 8d43d974efc48399cb58957ad49c8b26bf5a109c, Qwen3.5-4B-Q4_K_M.gguf.
     * Recorded with every task the model writes; since build order step 76 the file the reader loaded is measured
     * against it before every read ({@link ModelFileMeter}).
     */
    public static final String MODEL_FILE_S256 = "217002fa8008ef4fc6d548353a3aebef055a96e6ff8e0e2c0953ef8254a89c14";
}
