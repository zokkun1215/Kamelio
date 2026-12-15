モデル本体は src/assets/models/ に移し、vite が内容ハッシュつきで assets/ に
出力する(immutable で長期キャッシュされる。public/ 直置きだと no-cache で
毎回 13 MiB を取り直していた)。ライセンスだけここに残す。
