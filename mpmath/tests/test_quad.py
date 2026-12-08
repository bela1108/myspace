import pytest

from mpmath import (airyai, airyaizero, atan, cos, cosh, e, euler, exp, inf,
                    j, log, mp, pi, quad, quadrature_segments, quadgl,
                    quadosc, quadsubdiv, quadts, sign, sin, sinh, sqrt, tan)


def ae(a, b):
    return abs(a-b) < 10**(-mp.dps+5)

def test_basic_integrals():
    for prec in [15, 30, 100]:
        mp.dps = prec
        assert ae(quadts(lambda x: x**3 - 3*x**2, [-2, 4]), -12)
        assert ae(quadgl(lambda x: x**3 - 3*x**2, [-2, 4]), -12)
        assert ae(quadts(sin, [0, pi]), 2)
        assert ae(quadts(sin, [0, 2*pi]), 0)
        assert ae(quadts(exp, [-inf, -1]), 1/e)
        assert ae(quadts(lambda x: exp(-x), [0, inf]), 1)
        assert ae(quadts(lambda x: exp(-x*x), [-inf, inf]), sqrt(pi))
        assert ae(quadts(lambda x: 1/(1+x*x), [-1, 1]), pi/2)
        assert ae(quadts(lambda x: 1/(1+x*x), [-inf, inf]), pi)
        assert ae(quadts(lambda x: 2*sqrt(1-x*x), [-1, 1]), pi)
    pytest.raises(ValueError, lambda: quad(sin, [1, 2], method="spam"))

def test_quad_verbose(capsys):
    assert quad(sin, [1, 2], verbose=True).ae(0.95644914241528212)
    captured = capsys.readouterr()
    assert captured.out.find("Integrating from") >= 0
    mp._gauss_legendre.clear()
    assert quad(lambda x: exp(-x), [0, inf], verbose=True,
                method='gauss-legendre').ae(1)
    captured = capsys.readouterr()
    assert captured.out.find("Computing nodes") >= 0

def test_multiple_intervals():
    y,err = quad(lambda x: sign(x), [-0.5, 0.9, 1], maxdegree=2, error=True)
    assert abs(y-0.5) < 2*err


def test_quadrature_segments_zero_mass():
    result = quadrature_segments(lambda x: mp.zero, [0, 1, 2])
    assert not result.pending
    assert result.value == 0
    assert result.error == 0
    assert all(segment.status == 'accepted' for segment in result.segments)
    assert all(segment.value == 0 and segment.error == 0 for segment in result.segments)


def test_quadrature_segments_pending_and_strict():
    result = quadrature_segments(lambda x: sin(x*x), [0, 100], maxintervals=1)
    assert result.pending
    assert result.value != result.estimated_value
    with pytest.raises(mp.NoConvergence):
        quadsubdiv(lambda x: sin(x*x), [0, 100], maxintervals=1, strict=True)


def test_quadrature_segments_reordering():
    f = lambda x: exp(-x*x)
    ordered = quadrature_segments(f, [[0, 1], [1, 2], [2, 3]])
    reordered = quadrature_segments(f, [[2, 3], [0, 1], [1, 2]])
    assert reordered.value.ae(ordered.value)
    assert reordered.error.ae(ordered.error)
    assert reordered.evaluations == ordered.evaluations
    assert [(segment.start, segment.end) for segment in reordered.segments] == \
           [(segment.start, segment.end) for segment in ordered.segments]


def test_quadrature_segments_evaluation_budget():
    limited = quadrature_segments(lambda x: x, [0, 1], max_evaluations=12)
    assert limited.pending
    assert limited.evaluations == 0
    assert limited.value == 0
    assert limited.estimated_value == 0

    result = quadrature_segments(lambda x: x, [0, 1])
    bounded = quadrature_segments(
        lambda x: x, [0, 1], max_evaluations=2*result.evaluations)
    assert bounded.evaluations <= 2 * result.evaluations


def test_quadrature_segments_unit_change():
    scale = mp.mpf(2)
    result_x = quadrature_segments(lambda x: exp(-x*x), [0, 1])
    result_u = quadrature_segments(
        lambda u: scale * exp(-(scale*u)**2), [0, 1/scale])
    assert result_u.value.ae(result_x.value)
    assert result_u.error.ae(result_x.error)


def test_quadrature_segments_reversed_interval():
    forward = quadrature_segments(lambda x: exp(-x*x), [0, 1])
    reverse = quadrature_segments(lambda x: exp(-x*x), [1, 0])
    assert reverse.value.ae(-forward.value)


def test_quadrature_segments_reference_fixtures():
    fixtures = []
    for a in range(1, 5):
        for b in range(1, 5):
            fixtures.append((lambda x, a=a, b=b: x**a * (1-x)**b,
                             0, 1, mp.beta(a+1, b+1)))
    for k in range(1, 41):
        fixtures.append((lambda x, k=k: x**k, 0, 1, 1/(k+1)))
    for k in range(1, 21):
        fixtures.append((lambda x, k=k: exp(k*x),
                         0, 1, (exp(k)-1)/k))
    for k in range(1, 21):
        fixtures.append((lambda x, k=k: sin(k*x),
                         0, 1, (1-cos(k))/k))
    assert len(fixtures) == 96

    for f, start, end, reference in fixtures:
        baseline = quadrature_segments(f, [start, end])
        audited = quadrature_segments(
            f, [start, end], max_evaluations=2*baseline.evaluations)
        assert not audited.pending
        assert audited.evaluations <= 2 * baseline.evaluations
        assert abs(audited.value-reference) / abs(reference) < mp.mpf('1e-8')


def test_quad_symmetry():
    assert quadts(sin, [-1, 1]) == 0
    assert quadgl(sin, [-1, 1]) == 0

def test_quad_infinite_mirror():
    # Check mirrored infinite interval
    assert ae(quad(lambda x: exp(-x*x), [inf,-inf]), -sqrt(pi))
    assert ae(quad(lambda x: exp(x), [0,-inf]), -1)

def test_quadgl_linear():
    assert quadgl(lambda x: x, [0, 1], maxdegree=1).ae(0.5)

def test_complex_integration():
    assert quadts(lambda x: x, [0, 1+j]).ae(j)

def test_quadosc():
    assert quadosc(lambda x: sin(x)/x, [0, inf], period=2*pi).ae(pi/2)
    # issue #652
    assert ae(quadosc(airyai, [-inf, 0], zeros=lambda n: -airyaizero(-n)), 2/3)

# Double integrals
def test_double_trivial():
    assert ae(quadts(lambda x, y: x, [0, 1], [0, 1]), 0.5)
    assert ae(quadts(lambda x, y: x, [-1, 1], [-1, 1]), 0.0)

def test_double_1():
    assert ae(quadts(lambda x, y: cos(x+y/2), [-pi/2, pi/2], [0, pi]), 4)

def test_double_2():
    assert ae(quadts(lambda x, y: (x-1)/((1-x*y)*log(x*y)), [0, 1], [0, 1]), euler)

def test_double_3():
    assert ae(quadts(lambda x, y: 1/sqrt(1+x*x+y*y), [-1, 1], [-1, 1]), 4*log(2+sqrt(3))-2*pi/3)

def test_double_4():
    assert ae(quadts(lambda x, y: 1/(1-x*x * y*y), [0, 1], [0, 1]), pi**2 / 8)

def test_double_5():
    assert ae(quadts(lambda x, y: 1/(1-x*y), [0, 1], [0, 1]), pi**2 / 6)

def test_double_6():
    assert ae(quadts(lambda x, y: exp(-(x+y)), [0, inf], [0, inf]), 1)

def test_double_7():
    assert ae(quadts(lambda x, y: exp(-x*x-y*y), [-inf, inf], [-inf, inf]), pi)


# Test integrals from "Experimentation in Mathematics" by Borwein,
# Bailey & Girgensohn
def test_expmath_integrals():
    for prec in [15, 30, 50]:
        mp.dps = prec
        assert ae(quadts(lambda x: x/sinh(x), [0, inf]),                    pi**2 / 4)
        assert ae(quadts(lambda x: log(x)**2 / (1+x**2), [0, inf]),         pi**3 / 8)
        assert ae(quadts(lambda x: (1+x**2)/(1+x**4), [0, inf]),            pi/sqrt(2))
        assert ae(quadts(lambda x: log(x)/cosh(x)**2, [0, inf]),            log(pi)-2*log(2)-euler)
        assert ae(quadts(lambda x: log(1+x**3)/(1-x+x**2), [0, inf]),       2*pi*log(3)/sqrt(3))
        assert ae(quadts(lambda x: log(x)**2 / (x**2+x+1), [0, 1]),         8*pi**3 / (81*sqrt(3)))
        assert ae(quadts(lambda x: log(cos(x))**2, [0, pi/2]),              pi/2 * (log(2)**2+pi**2/12))
        assert ae(quadts(lambda x: x**2 / sin(x)**2, [0, pi/2]),            pi*log(2))
        assert ae(quadts(lambda x: x**2/sqrt(exp(x)-1), [0, inf]),          4*pi*(log(2)**2 + pi**2/12))
        assert ae(quadts(lambda x: x*exp(-x)*sqrt(1-exp(-2*x)), [0, inf]),  pi*(1+2*log(2))/8)

# Do not reach full accuracy
@pytest.mark.xfail
def test_expmath_fail():
    assert ae(quadts(lambda x: sqrt(tan(x)), [0, pi/2]),          pi*sqrt(2)/2)
    assert ae(quadts(lambda x: atan(x)/(x*sqrt(1-x**2)), [0, 1]), pi*log(1+sqrt(2))/2)
    assert ae(quadts(lambda x: log(1+x**2)/x**2, [0, 1]),         pi/2-log(2))
    assert ae(quadts(lambda x: x**2/((1+x**4)*sqrt(1-x**4)), [0, 1]),     pi/8)
