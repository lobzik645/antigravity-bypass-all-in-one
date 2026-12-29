fn main() {
    println!("cargo:rerun-if-env-changed=LUNA_REQUIRE_ADMIN");
    // Embed requireAdministrator on release builds (or opt-in debug) so `cargo test` runs without UAC error 740.
    let require_admin = std::env::var("PROFILE").as_deref() == Ok("release")
        || std::env::var("LUNA_REQUIRE_ADMIN").as_deref() == Ok("1");

    let trust_info = if require_admin {
        r#"
  <trustInfo xmlns="urn:schemas-microsoft-com:asm.v3">
    <security>
      <requestedPrivileges>
        <requestedExecutionLevel level="requireAdministrator" uiAccess="false" />
      </requestedPrivileges>
    </security>
  </trustInfo>"#
    } else {
        ""
    };

    let manifest = format!(
        r#"
<assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0">
  <dependency>
    <dependentAssembly>
      <assemblyIdentity
        type="win32"
        name="Microsoft.Windows.Common-Controls"
        version="6.0.0.0"
        processorArchitecture="*"
        publicKeyToken="6595b64144ccf1df"
        language="*"
      />
    </dependentAssembly>
  </dependency>{trust_info}
</assembly>
"#
    );

    let windows = tauri_build::WindowsAttributes::new().app_manifest(manifest);
    tauri_build::try_build(tauri_build::Attributes::new().windows_attributes(windows))
        .expect("failed to run tauri-build");
}