<?php

declare(strict_types=1);

namespace YourVendor\SecurityScan\Formatters;

use Symfony\Component\Console\Output\OutputInterface;
use YourVendor\SecurityScan\ScanResult;

interface Formatter
{
    public function render(ScanResult $result, OutputInterface $output): void;
}
