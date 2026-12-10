<?php

declare(strict_types=1);

namespace Hoseininjast\SecurityScan\Formatters;

use Symfony\Component\Console\Output\OutputInterface;
use Hoseininjast\SecurityScan\ScanResult;

interface Formatter
{
    public function render(ScanResult $result, OutputInterface $output): void;
}
