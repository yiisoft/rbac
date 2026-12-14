<?php

declare(strict_types=1);

namespace Yiisoft\Rbac;

use function array_key_exists;

final class RuleContext
{
    /**
     * @param array<string, mixed> $parameters Name-value pairs that will be used to determine if access is granted.
     */
    public function __construct(
        private readonly RuleFactoryInterface $ruleFactory,
        private readonly array $parameters,
    ) {}

    /**
     * @return array<string, mixed> Name-value pairs that will be used to determine if access is granted.
     */
    public function getParameters(): array
    {
        return $this->parameters;
    }

    public function getParameterValue(string $name): mixed
    {
        return $this->parameters[$name] ?? null;
    }

    public function hasParameter(string $name): bool
    {
        return array_key_exists($name, $this->parameters);
    }

    public function createRule(string $name): RuleInterface
    {
        return $this->ruleFactory->create($name);
    }
}
