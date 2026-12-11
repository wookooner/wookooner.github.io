---
title: "RVA"
ko: "상대 가상 주소"
kind: "concept"
aliases: ["Relative virtual address"]
summary: "이미지 베이스를 기준으로 한 이미지 내부 위치다."
defined_in: "Windows 이진 파일과 디버그 정보"
related: ["[[Symbols]]"]
status: "draft"
---

## 어떻게 쓰이나

이미지 베이스를 기준으로 한 이미지 내부 위치다.

## 헷갈리는 점

파일 오프셋과 달라서 원본 파일에서 같은 숫자만큼 이동한다고 같은 바이트가 나오지는 않는다.

## 확인 방법

수집 문헌 027번(「“Move aside, signature scanning!” Better kernel data discovery through lookaside lists」)에서 이 용례를 확인할 수 있다. 배경: [Microsoft PE 형식 명세](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).
