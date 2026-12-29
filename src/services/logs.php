<?php

/**
 * Recurso «logs»: lectura de los registros del sitio (WooCommerce → wc-logs y wp-content/debug.log).
 *   GET /logs                              lista de archivos (nombre, tamaño, fecha). `search` filtra por nombre.
 *   GET /logs?file=<nombre>[&lines=200][&search=texto]   últimas líneas del archivo (o las que contienen `search`).
 * Solo lectura, apagado en los tokens nuevos. Lista blanca: archivos *.log de esas dos carpetas, sin subcarpetas.
 * Las líneas salen con llaves, tokens, contraseñas y cabeceras de autorización tapadas.
 */
class FRAPWP_LOGS
{
    const MAX_LINES = 1000;
    const DEFAULT_LINES = 200;
    const MAX_BYTES = 524288; // se lee solo el final del archivo (512 KB)

    /** Carpetas permitidas: clave => ruta absoluta. */
    public static function dirs()
    {
        $dirs = [];
        $upload = wp_upload_dir(null, false);
        $wc = defined('WC_LOG_DIR') ? WC_LOG_DIR : trailingslashit($upload['basedir']) . 'wc-logs/';
        $dirs['wc-logs'] = untrailingslashit($wc);
        $dirs['wp-content'] = untrailingslashit(WP_CONTENT_DIR);
        return apply_filters('frapwp_log_dirs', $dirs);
    }

    /** Archivos legibles: [id => ['name','dir','path','size','modified']]. El id es «carpeta/nombre». */
    public static function files()
    {
        $out = [];
        foreach (self::dirs() as $key => $dir) {
            $real = realpath($dir);
            if (!$real || !is_dir($real)) {
                continue;
            }
            foreach ((array) scandir($real) as $name) {
                if (!preg_match('/^[A-Za-z0-9._-]+\.log$/', $name)) {
                    continue;
                }
                // en wp-content solo debug.log; el resto de la carpeta no es de registros
                if ('wp-content' === $key && 'debug.log' !== $name) {
                    continue;
                }
                $path = $real . DIRECTORY_SEPARATOR . $name;
                if (!is_file($path) || is_link($path) || !is_readable($path)) {
                    continue;
                }
                $out[$key . '/' . $name] = [
                    'file' => $key . '/' . $name,
                    'size' => (int) filesize($path),
                    'modified' => wp_date('Y-m-d H:i:s', (int) filemtime($path)),
                    'path' => $path,
                ];
            }
        }
        uasort($out, function ($a, $b) {
            return strcmp($b['modified'], $a['modified']);
        });
        return $out;
    }

    /** Tapa lo que parece un secreto. */
    public static function redact($line)
    {
        $line = preg_replace('/(authorization|x-api-key|x-frap-token|api[_-]?key|client[_-]?secret|secret|password|passwd|token|bearer)(["\']?\s*[:=]\s*["\']?)(?:Bearer\s+|Basic\s+)?[^\s"\',;&}\]]+/i', '$1$2[oculto]', $line);
        $line = preg_replace('/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]{12,}/', '$1 [oculto]', $line);
        return $line;
    }

    public static function handle(WP_REST_Request $request)
    {
        $files = self::files();
        $file = (string) $request->get_param('file');
        $search = (string) $request->get_param('search');

        if ('' === $file) {
            $list = [];
            foreach ($files as $f) {
                if ('' !== $search && false === stripos($f['file'], $search)) {
                    continue;
                }
                unset($f['path']);
                $list[] = $f;
            }
            return $list;
        }

        if (!isset($files[$file])) {
            return new WP_Error('frapwp_log_file', 'Archivo no disponible: ' . sanitize_text_field($file) . '. Ver GET /logs para la lista.', ['status' => 404]);
        }
        $f = $files[$file];
        $lines = (int) $request->get_param('lines');
        $lines = $lines > 0 ? min($lines, self::MAX_LINES) : self::DEFAULT_LINES;

        $size = $f['size'];
        $fh = fopen($f['path'], 'rb');
        if (!$fh) {
            return new WP_Error('frapwp_log_read', 'No se pudo leer el archivo.', ['status' => 500]);
        }
        $start = max(0, $size - self::MAX_BYTES);
        fseek($fh, $start);
        $chunk = (string) stream_get_contents($fh, self::MAX_BYTES);
        fclose($fh);

        $all = preg_split('/\r\n|\n|\r/', $chunk);
        if ($start > 0) {
            array_shift($all); // primera línea probablemente cortada
        }
        $all = array_values(array_filter($all, function ($l) {
            return '' !== trim($l);
        }));
        if ('' !== $search) {
            $all = array_values(array_filter($all, function ($l) use ($search) {
                return false !== stripos($l, $search);
            }));
        }
        $total = count($all);
        $all = array_slice($all, -$lines);
        $all = array_map([self::class, 'redact'], $all);

        return [
            'file' => $f['file'],
            'size' => $size,
            'modified' => $f['modified'],
            'partial' => $start > 0,
            'search' => $search,
            'matched' => $total,
            'returned' => count($all),
            'lines' => $all,
        ];
    }
}
