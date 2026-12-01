package mldsa

func (this MLDSA) OnError(fn func([]error)) MLDSA {
    fn(this.Errors)

    return this
}

