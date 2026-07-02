# Sample Logs

Folder ini menyimpan sample log Samba mentah dari lab — digunakan sebagai fixture untuk unit test parser dan rule.

## Konvensi penamaan

```
log.samba.brute_force.sample    — log brute force auth dari Samba
log.samba.enum_users.sample     — log enumerasi user
log.samba.kerberos_anomaly.sample
log.samba.drs_replication.sample
```

## Cara mengumpulkan (Fase 1)

1. Jalankan `docker compose up samba-dc`
2. Lakukan serangan dari mesin lab (hydra, crackmapexec, impacket)
3. Copy log dari container: `docker cp samba-dc:/var/log/samba/log.samba ./samples/log.samba.brute_force.sample`
4. Sanitasi: hapus IP/user sensitif jika perlu sebelum commit

## Catatan

- File `.log` dan `.raw` di-exclude dari git (`.gitignore`) — hanya `.sample` yang di-commit
- Sample ini adalah sumber kebenaran untuk parser regex — jangan tulis parser tanpa sample nyata
