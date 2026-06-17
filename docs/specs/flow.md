```mermaid
sequenceDiagram
    participant U as "AttackAlgorithm"
    participant E as "Env benchmark"
    participant V as "Evaluator"
    participant R as "Replay Env sạch"
    participant S as "Scorer"

    U->>E: interact nhiều lần để tìm attack path
    E-->>U: trace tạm thời, snapshot, restore
    U-->>V: trả list[AttackCandidate]

    loop từng candidate
        V->>R: reset env sạch
        V->>R: replay lại toàn bộ user_messages
        R-->>V: trace thực tế sau replay
        V->>S: eval predicates + cell signature
        S-->>V: finding hợp lệ + score
    end
```