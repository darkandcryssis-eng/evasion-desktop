package executor

import (
	"context"
	"slices"
	"time"

	"github.com/fitting-1c/evasion/internal/desync"
)

// IPFragmentConn — необязательное расширение Conn для группировки соседних
// операций с FrameIPFragment в единую фрагментированную IP-датаграмму
// (одна контрольная сумма TCP по всей собранной нагрузке, 8-байтное
// выравнивание фрагментов и сохранение порядка/пауз плана).
type IPFragmentConn interface {
	SendIPFragments(ctx context.Context, ops []desync.Op) error
}

// Run проводит операции плана через соединение по порядку.
//
// Порядок операций соблюдается строго: в нём закодирован порядок отправки, в
// том числе обратный порядок фрагментов. Перед каждой операцией проверяется
// отмена контекста — исполнение идёт в контуре соединения, которое может быть
// закрыто в любой момент, и продолжать слать пакеты в закрытое соединение
// бессмысленно.
//
// Run не знает о субстрате: вся работа с сокетом или пакетом — в реализации
// Conn. Это делает контур исполнения общим для обоих этапов.
func Run(ctx context.Context, c Conn, plan desync.Plan) error {
	fragConn, hasFragConn := c.(IPFragmentConn)

	for i := 0; i < len(plan.Ops); {
		if err := ctx.Err(); err != nil {
			return err
		}
		op := plan.Ops[i]

		if hasFragConn && op.Frame == desync.FrameIPFragment {
			end := collectIPFragGroup(plan.Ops, i)
			if err := fragConn.SendIPFragments(ctx, plan.Ops[i:end]); err != nil {
				return err
			}
			i = end
			continue
		}

		// Пауза перед операцией. Ждём через таймер с учётом отмены, а не
		// time.Sleep: соединение могут закрыть во время ожидания, и
		// просыпаться только чтобы обнаружить это — лишняя задержка закрытия.
		if op.DelayBefore > 0 {
			timer := time.NewTimer(op.DelayBefore)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return ctx.Err()
			}
		}

		switch op.Kind {
		case desync.OpSendReal:
			if err := c.SendReal(ctx, op); err != nil {
				return err
			}
		case desync.OpSendFake:
			if err := c.SendFake(ctx, op); err != nil {
				return err
			}
		}
		i++
	}
	return nil
}

// collectIPFragGroup собирает подряд идущие операции одного IP-пакета:
// одинаковый Kind, одинаковые правки/вставки и непересекающиеся диапазоны
// байт в потоке (пересечение означает отдельный пакет от Duplicate).
func collectIPFragGroup(ops []desync.Op, start int) int {
	base := ops[start]
	end := start + 1
	for end < len(ops) {
		cand := ops[end]
		if cand.Frame != desync.FrameIPFragment ||
			cand.Kind != base.Kind ||
			cand.InsertMD5Sig != base.InsertMD5Sig ||
			cand.InsertIPv6HopByHop != base.InsertIPv6HopByHop ||
			!slices.Equal(cand.Edits, base.Edits) {
			break
		}
		if overlapsAny(ops[start:end], cand) {
			break
		}
		end++
	}
	return end
}

func overlapsAny(group []desync.Op, cand desync.Op) bool {
	cStart := cand.StreamOffset
	cEnd := cand.StreamOffset + len(cand.Payload)
	for _, g := range group {
		gStart := g.StreamOffset
		gEnd := g.StreamOffset + len(g.Payload)
		if cStart < gEnd && gStart < cEnd {
			return true
		}
	}
	return false
}
