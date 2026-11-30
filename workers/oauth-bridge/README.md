# Hyperbee OAuth Köprüsü (Ücretsiz Cloudflare Worker)

[![Deploy to Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/eymenarabaci/is-gelistirme/tree/main/workers/oauth-bridge)

Bu küçük servis, uygulamayı kullanan şirket yöneticilerinin Apps Script veya manuel GitHub PAT ile uğraşmadan tek tıkla **"Google Drive’ı Bağla"** ve **"GitHub ile Bağla"** demesini sağlar. Hiçbir dosya veya şirket verisi saklamaz; Cloudflare ücretsiz katmanında (günde 100.000 istek) tamamen ücretsiz çalışır.

## 1 Dakikalık Tek Tıkla Kurulum (Terminal Gerektirmez)

1. Yukarıdaki **Deploy to Cloudflare** butonuna tıklayıp kendi ücretsiz Cloudflare hesabınızda **Allow & Deploy** deyin.
2. Açılan formda gizli anahtarları girin (`BRIDGE_SECRET` için rastgele 32+ karakter, Drive için `GOOGLE_CLIENT_ID` / `GOOGLE_CLIENT_SECRET`, GitHub için `GITHUB_CLIENT_ID`).
   - Google Cloud OAuth yönlendirme adresine (`Authorized redirect URI`): `https://<worker-adresiniz>.workers.dev/google/callback` ekleyin.
   - GitHub OAuth App ayarlarında **Enable Device Flow** kutusunu işaretleyin.
3. Oluşan `https://hyperbee-oauth-bridge.<altadiniz>.workers.dev` adresini uygulamadaki **Ayarlar → Entegrasyonlar → Tek Tık OAuth Köprüsü** kutusuna yapıştırıp **Köprüyü Test Et** deyin.
