// Generated from src/embedded_web_data.h by scripts/extract_web_assets.py — do not edit.

pub struct EmbeddedFile {
    pub path: &'static str,
    pub mime_type: &'static str,
    pub etag: Option<&'static str>,
    pub data: &'static [u8],
    pub gzip_encoded: bool,
    pub has_hash: bool,
}

static DATA_assets_icon_192_png: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_icon-192.png"));
static DATA_assets_icon_512_png: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_icon-512.png"));
static DATA_assets_mp2_decoder_CMFklPnV_wasm: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_mp2_decoder-CMFklPnV.wasm"));
static DATA_assets_player_Cs2WCkNU_js: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_player-Cs2WCkNU.js"));
static DATA_assets_status_DUPHQCtB_js: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_status-DUPHQCtB.js"));
static DATA_assets_use_theme_DtUQ64cN_css: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_use-theme-DtUQ64cN.css"));
static DATA_assets_use_theme_rXeLS7WT_js: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/assets_use-theme-rXeLS7WT.js"));
static DATA_player_html: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/player.html"));
static DATA_status_html: &[u8] = include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/assets/status.html"));

pub static EMBEDDED_FILES: &[EmbeddedFile] = &[
    EmbeddedFile { path: "/assets/icon-192.png", mime_type: "image/png", etag: Some("425cfc9d08c588264875af0f7fd4cae063b584ed65d132d9b56fa7cb644e8138"), data: DATA_assets_icon_192_png, gzip_encoded: false, has_hash: true },
    EmbeddedFile { path: "/assets/icon-512.png", mime_type: "image/png", etag: Some("d3d5f09aec35159b9ff079977e6255bb60b33fea15eee62eff7715de6626bdac"), data: DATA_assets_icon_512_png, gzip_encoded: false, has_hash: true },
    EmbeddedFile { path: "/assets/mp2_decoder-CMFklPnV.wasm", mime_type: "application/wasm", etag: None, data: DATA_assets_mp2_decoder_CMFklPnV_wasm, gzip_encoded: true, has_hash: true },
    EmbeddedFile { path: "/assets/player-Cs2WCkNU.js", mime_type: "application/javascript; charset=utf-8", etag: None, data: DATA_assets_player_Cs2WCkNU_js, gzip_encoded: true, has_hash: true },
    EmbeddedFile { path: "/assets/status-DUPHQCtB.js", mime_type: "application/javascript; charset=utf-8", etag: None, data: DATA_assets_status_DUPHQCtB_js, gzip_encoded: true, has_hash: true },
    EmbeddedFile { path: "/assets/use-theme-DtUQ64cN.css", mime_type: "text/css; charset=utf-8", etag: None, data: DATA_assets_use_theme_DtUQ64cN_css, gzip_encoded: true, has_hash: true },
    EmbeddedFile { path: "/assets/use-theme-rXeLS7WT.js", mime_type: "application/javascript; charset=utf-8", etag: None, data: DATA_assets_use_theme_rXeLS7WT_js, gzip_encoded: true, has_hash: true },
    EmbeddedFile { path: "/player.html", mime_type: "text/html; charset=utf-8", etag: None, data: DATA_player_html, gzip_encoded: false, has_hash: false },
    EmbeddedFile { path: "/status.html", mime_type: "text/html; charset=utf-8", etag: None, data: DATA_status_html, gzip_encoded: false, has_hash: false },
];
