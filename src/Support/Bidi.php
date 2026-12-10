<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Support;

use Illuminate\Support\HtmlString;

/**
 * Right-to-left text with embedded code ($request->all(), config keys, commands) is reordered by
 * the browser's bidi algorithm. This escapes the text and wraps every run of non-Arabic-script
 * characters that contains Latin letters or digits in <bdi dir="ltr">, so code reads as written.
 */
final class Bidi
{
    public static function isolate(string $text): HtmlString
    {
        $html = preg_replace_callback(
            '/[^\p{Arabic}\n]+/u',
            static function (array $match): string {
                $run = $match[0];
                $trimmed = trim($run);

                if ($trimmed === '' || preg_match('/[A-Za-z0-9$]/', $trimmed) !== 1) {
                    return e($run);
                }

                $lead = substr($run, 0, strlen($run) - strlen(ltrim($run)));
                $tail = substr($run, strlen(rtrim($run)));

                // An unbalanced bracket or a final full stop belongs to the surrounding sentence.
                while (str_starts_with($trimmed, '(') && substr_count($trimmed, '(') > substr_count($trimmed, ')')) {
                    $lead .= '(';
                    $trimmed = ltrim(substr($trimmed, 1));
                }

                while ((str_ends_with($trimmed, ')') && substr_count($trimmed, ')') > substr_count($trimmed, '(')) || str_ends_with($trimmed, '.')) {
                    $tail = substr($trimmed, -1).$tail;
                    $trimmed = rtrim(substr($trimmed, 0, -1));
                }

                if ($trimmed === '') {
                    return e($lead.$tail);
                }

                return e($lead).'<bdi dir="ltr">'.e($trimmed).'</bdi>'.e($tail);
            },
            $text,
        );

        return new HtmlString($html ?? e($text));
    }

    /** Isolates only for right-to-left pages; plain escaped text otherwise. */
    public static function text(string $text, bool $rtl): HtmlString
    {
        return $rtl ? self::isolate($text) : new HtmlString(e($text));
    }
}
