---
title: "Credential Guard"
ko: "자격 증명 격리"
kind: "mitigation"
aliases: []
summary: "가상화 기반 보안으로 일부 자격 증명 관련 비밀을 일반 운영체제와 격리하는 기능이다."
defined_in: "Windows 부팅 및 가상화 기반 보안"
related: ["[[VBS]]"]
status: "draft"
---

## 어떻게 쓰이나

가상화 기반 보안으로 일부 자격 증명 관련 비밀을 일반 운영체제와 격리하는 기능이다.

## 헷갈리는 점

VBS라는 기반 기술 전체나 모든 인증정보의 보호를 뜻하지 않는다.

## 확인 방법

수집 문헌 110번(「Secured-core PCs: A brief showcase of chip-to-cloud security against kernel attacks」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/bringup/device-guard-and-credential-guard).
