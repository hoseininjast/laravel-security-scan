<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use Hoseininjast\SecurityScan\ScanResult;
use Symfony\Component\Console\Output\OutputInterface;

interface Formatter
{
    public function render(ScanResult $result, OutputInterface $output): void;
}
