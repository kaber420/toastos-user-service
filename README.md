# ToastOS User Service

Servicios de autenticación y gestión de usuarios Linux/PAM para ToastOS:

- **`toast-authd`**: broker privilegiado por Unix socket (`/run/toastnms/auth.sock`) con verificación `SO_PEERCRED` para operaciones PAM, grupos y TOTP.
- **`casaos-user-service`**: servicio HTTP sin privilegios (`User=toastauth`) que gestiona sesiones, 2FA (TOTP), rate limiting y API de usuarios.

## Compilación

```bash
CGO_ENABLED=0 go build -o toast-authd ./cmd/toast-authd
CGO_ENABLED=0 go build -o casaos-user-service ./cmd/toast-user-service
```

## Licencia

Distribuido bajo licencia **GPL-3.0-or-later**. Ver [LICENSE](LICENSE).
