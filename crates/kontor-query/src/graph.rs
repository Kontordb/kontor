//! Property graphs (SQL/PGQ): checking their definitions, and turning
//! `GRAPH_TABLE` into a query over their tables.
//!
//! A match binds each element of the pattern to a row of one of the graph's
//! tables. For each way to pick those tables (and, for quantified edges, how
//! many edges, and for edges that go either way, which way), the rows are a
//! join of the tables' rows; `GRAPH_TABLE` is the union of these joins. Each
//! join reads its tables as any query does, with their policies, and finds
//! edges by comparing their ends with their vertices' keys, which narrows a
//! table's key range where the pattern fixes a vertex.

use alloc::borrow::ToOwned as _;
use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use kontor_ir::{
    Direction, ElementTable, End, Expr, Graph, GraphTable, Join, Label, LabelExpr, Named, OnFail,
    Op, PathMode, Query, Step, Value,
};

use crate::QueryError;
use crate::catalog::{Catalog, TableInfo};
use crate::plan::check_row_expr;

/// A `GRAPH_TABLE` becomes at most so many joins.
const MAX_BRANCHES: usize = 4096;

/// Finding them tries at most so many choices.
const MAX_TRIES: usize = 1 << 20;

/// A graph as it is kept: every key, end and property said.
pub(crate) fn define(catalog: &Catalog, g: &Graph) -> Result<Graph, QueryError> {
    let plain = |n: &str| {
        if n.contains(['.', '$']) {
            Err(QueryError::Ambiguous(n.into()))
        } else {
            Ok(())
        }
    };
    plain(&g.name.name)?;
    if g.vertices.is_empty() {
        return Err(QueryError::Shape);
    }
    let mut seen: Vec<&str> = Vec::new();
    for e in g.vertices.iter().chain(&g.edges) {
        plain(&e.alias)?;
        if seen.contains(&e.alias.as_str()) {
            return Err(QueryError::Exists(e.alias.clone()));
        }
        seen.push(&e.alias);
    }
    let mut vertices = Vec::new();
    for v in &g.vertices {
        vertices.push(element(catalog, v, None)?);
    }
    let mut edges = Vec::new();
    for e in &g.edges {
        let (from, to) = e.ends.as_ref().ok_or(QueryError::Shape)?;
        let t = catalog.table(&e.table)?;
        let from = end(catalog, t, from, &vertices, None)?;
        let to = end(catalog, t, to, &vertices, Some(&from))?;
        edges.push(element(catalog, e, Some((from, to)))?);
    }
    let out = Graph {
        name: g.name.clone(),
        vertices,
        edges,
    };
    consistent(catalog, &out)?;
    Ok(out)
}

/// An element table with its key and properties said.
fn element(
    catalog: &Catalog,
    e: &ElementTable,
    ends: Option<(End, End)>,
) -> Result<ElementTable, QueryError> {
    let t = catalog.table(&e.table)?;
    let key = if e.key.is_empty() {
        t.schema.key.clone()
    } else {
        e.key.clone()
    };
    for k in &key {
        let ty = &t
            .schema
            .columns
            .get(t.column(k)?)
            .ok_or(QueryError::Corrupt)?
            .ty;
        if matches!(ty, kontor_ir::Type::Json) {
            return Err(QueryError::Type);
        }
    }
    let mut labels: Vec<Label> = Vec::new();
    for l in &e.labels {
        if labels.iter().any(|x| x.name == l.name) {
            return Err(QueryError::Exists(l.name.clone()));
        }
        let properties = match &l.properties {
            None => t
                .schema
                .columns
                .iter()
                .map(|c| (c.name.clone(), Expr::Column(c.name.clone())))
                .collect(),
            Some(p) => p.clone(),
        };
        for (i, (name, ex)) in properties.iter().enumerate() {
            if name.contains(['.', '$']) {
                return Err(QueryError::Ambiguous(name.clone()));
            }
            if properties.iter().take(i).any(|(n, _)| n == name) {
                return Err(QueryError::Exists(name.clone()));
            }
            // A property is a function of its row.
            map(ex, &mut |c| Ok(Expr::Column(c.to_owned())))?;
            check_row_expr(catalog, t, ex)?;
            // Labels of one table give a property one meaning.
            let other = labels.iter().flat_map(|l| l.properties.iter().flatten());
            if other.into_iter().any(|(n, x)| n == name && x != ex) {
                return Err(QueryError::Ambiguous(name.clone()));
            }
        }
        labels.push(Label {
            name: l.name.clone(),
            properties: Some(properties),
        });
    }
    Ok(ElementTable {
        table: e.table.clone(),
        alias: e.alias.clone(),
        key,
        labels,
        ends,
    })
}

/// An edge's end with its columns said: those given, or those of its one
/// foreign key to the vertex table, which `other`, the source, does not use.
fn end(
    catalog: &Catalog,
    t: &TableInfo,
    e: &End,
    vertices: &[ElementTable],
    other: Option<&End>,
) -> Result<End, QueryError> {
    let v = vertices
        .iter()
        .find(|v| v.alias == e.vertex)
        .ok_or_else(|| QueryError::Unknown(e.vertex.clone()))?;
    let vt = catalog.table(&v.table)?;
    let (columns, references) = if e.columns.is_empty() {
        let names = |info: &TableInfo, at: &[usize]| -> Result<Vec<String>, QueryError> {
            at.iter()
                .map(|i| {
                    Ok(info
                        .schema
                        .columns
                        .get(*i)
                        .ok_or(QueryError::Corrupt)?
                        .name
                        .clone())
                })
                .collect()
        };
        let mut found = Vec::new();
        for r in t.references.iter().filter(|r| r.table == v.table) {
            let (c, to) = (names(t, &r.columns)?, names(vt, &r.to)?);
            if !e.references.is_empty() && e.references != to {
                continue;
            }
            if other.is_some_and(|o| o.vertex == e.vertex && o.columns == c) {
                continue;
            }
            found.push((c, to));
        }
        match found.len() {
            1 => found.pop().ok_or(QueryError::Corrupt)?,
            0 => return Err(QueryError::Unknown(e.vertex.clone())),
            _ => return Err(QueryError::Ambiguous(e.vertex.clone())),
        }
    } else {
        let references = if e.references.is_empty() {
            v.key.clone()
        } else {
            e.references.clone()
        };
        (e.columns.clone(), references)
    };
    if columns.len() != references.len() {
        return Err(QueryError::Shape);
    }
    for (a, b) in columns.iter().zip(&references) {
        let ta = &t
            .schema
            .columns
            .get(t.column(a)?)
            .ok_or(QueryError::Corrupt)?
            .ty;
        let tb = &vt
            .schema
            .columns
            .get(vt.column(b)?)
            .ok_or(QueryError::Corrupt)?
            .ty;
        if crate::catalog::family(ta) != crate::catalog::family(tb)
            || matches!(ta, kontor_ir::Type::Json)
        {
            return Err(QueryError::Type);
        }
    }
    Ok(End {
        columns,
        vertex: e.vertex.clone(),
        references,
    })
}

/// Tables with a label give it the same properties, and properties with a
/// name that are columns have one type.
fn consistent(catalog: &Catalog, g: &Graph) -> Result<(), QueryError> {
    let mut labels: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut types = BTreeMap::new();
    for e in g.vertices.iter().chain(&g.edges) {
        let t = catalog.table(&e.table)?;
        for l in &e.labels {
            let mut names: Vec<&str> = l
                .properties
                .iter()
                .flatten()
                .map(|(n, _)| n.as_str())
                .collect();
            names.sort_unstable();
            if *labels.entry(&l.name).or_insert_with(|| names.clone()) != names {
                return Err(QueryError::Shape);
            }
            for (n, x) in l.properties.iter().flatten() {
                let Expr::Column(c) = x else { continue };
                let ty = &t
                    .schema
                    .columns
                    .get(t.column(c)?)
                    .ok_or(QueryError::Corrupt)?
                    .ty;
                let ty = crate::catalog::family(ty);
                if *types.entry(n.as_str()).or_insert_with(|| ty.clone()) != ty {
                    return Err(QueryError::Type);
                }
            }
        }
    }
    Ok(())
}

/// An expression with its columns replaced; queries in it are refused.
fn map(e: &Expr, f: &mut dyn FnMut(&str) -> Result<Expr, QueryError>) -> Result<Expr, QueryError> {
    let all = |l: &[Expr], f: &mut dyn FnMut(&str) -> Result<Expr, QueryError>| {
        l.iter().map(|e| map(e, f)).collect::<Result<Vec<_>, _>>()
    };
    Ok(match e {
        Expr::Value(_) | Expr::Param(_) => e.clone(),
        Expr::Column(c) => f(c)?,
        Expr::Call(op, args) => Expr::Call(*op, all(args, f)?),
        Expr::Function(name, args) => Expr::Function(name.clone(), all(args, f)?),
        Expr::Cast(e, ty) => Expr::Cast(Box::new(map(e, f)?), ty.clone()),
        Expr::Json(j) => {
            let mut j = j.clone();
            j.of = map(&j.of, f)?;
            for (_, e) in &mut j.passing {
                *e = map(e, f)?;
            }
            for fail in [&mut j.spec.empty, &mut j.spec.error] {
                if let OnFail::Default(e) = fail {
                    *e = map(e, f)?;
                }
            }
            Expr::Json(j)
        }
        Expr::Scalar(_) | Expr::Exists(_) | Expr::Within(..) => return Err(QueryError::Shape),
    })
}

fn and(parts: Vec<Expr>) -> Expr {
    match parts.len() {
        0 => Expr::Value(Value::Bool(true)),
        1 => parts
            .into_iter()
            .next()
            .unwrap_or(Expr::Value(Value::Bool(true))),
        _ => Expr::Call(Op::And, parts),
    }
}

fn eq(a: Expr, b: Expr) -> Expr {
    Expr::Call(Op::Eq, vec![a, b])
}

fn not(e: Expr) -> Expr {
    Expr::Call(Op::Not, vec![e])
}

/// A column of the table under an alias.
fn at(alias: &str, column: &str) -> Expr {
    Expr::Column(format!("{alias}.{column}"))
}

/// An element of the pattern, after quantified edges are expanded: what it
/// has to be, and where it is.
struct Slot<'a> {
    edge: bool,
    labels: Vec<&'a LabelExpr>,
}

/// How an edge links two vertices.
enum Link {
    /// The edge, the vertex on its left and the one on its right, and which
    /// way it goes.
    Edge(usize, usize, usize, Direction),
    /// Two vertices that are one, for an edge matched no times.
    Same(usize, usize),
}

/// A pattern with its quantifiers fixed.
struct Expanded<'a> {
    slots: Vec<Slot<'a>>,
    links: Vec<Link>,
    /// Each path's vertices and edges, in order, and its mode.
    paths: Vec<(PathMode, Vec<usize>, Vec<usize>)>,
    /// Element filters, each with the slot its own name means.
    filters: Vec<(&'a Expr, Option<(&'a str, usize)>)>,
    /// The slots of names that mean one element.
    names: BTreeMap<&'a str, usize>,
}

/// A slot for an element: its name's, or a new one.
fn slot<'a>(
    x: &mut Expanded<'a>,
    name: Option<&'a str>,
    edge: bool,
    label: &'a LabelExpr,
    single: bool,
) -> Result<usize, QueryError> {
    if let (Some(n), true) = (name, single)
        && let Some(&s) = x.names.get(n)
    {
        let slot = x.slots.get_mut(s).ok_or(QueryError::Corrupt)?;
        if slot.edge != edge {
            return Err(QueryError::Ambiguous(n.to_owned()));
        }
        slot.labels.push(label);
        return Ok(s);
    }
    let s = x.slots.len();
    x.slots.push(Slot {
        edge,
        labels: vec![label],
    });
    if let (Some(n), true) = (name, single) {
        x.names.insert(n, s);
    }
    Ok(s)
}

const ANY: LabelExpr = LabelExpr::Any;

/// The pattern with each quantified edge matched `counts` times, in order.
fn expand<'a>(gt: &'a GraphTable, counts: &[u32]) -> Result<Expanded<'a>, QueryError> {
    let mut x = Expanded {
        slots: Vec::new(),
        links: Vec::new(),
        paths: Vec::new(),
        filters: Vec::new(),
        names: BTreeMap::new(),
    };
    let mut counts = counts.iter();
    for p in &gt.paths {
        let (mut vs, mut es) = (Vec::new(), Vec::new());
        let mut elements = p.elements.iter();
        let first = elements.next().ok_or(QueryError::Shape)?;
        let mut left = slot(&mut x, first.name.as_deref(), false, &first.label, true)?;
        x.filters.push((&first.filter, None));
        vs.push(left);
        while let (Some(e), Some(v)) = (elements.next(), elements.next()) {
            let (d, lo, hi) = e.edge.ok_or(QueryError::Shape)?;
            let quantified = (lo, hi) != (1, 1);
            let n = if quantified {
                *counts.next().ok_or(QueryError::Corrupt)?
            } else {
                1
            };
            let right = slot(&mut x, v.name.as_deref(), false, &v.label, true)?;
            if n == 0 {
                x.links.push(Link::Same(left, right));
            }
            let mut from = left;
            for i in 0..n {
                let s = slot(&mut x, e.name.as_deref(), true, &e.label, !quantified)?;
                let own = e.name.as_deref().filter(|_| quantified).map(|n| (n, s));
                x.filters.push((&e.filter, own));
                let to = if i.saturating_add(1) == n {
                    right
                } else {
                    let v = slot(&mut x, None, false, &ANY, true)?;
                    vs.push(v);
                    v
                };
                x.links.push(Link::Edge(s, from, to, d));
                es.push(s);
                from = to;
            }
            x.filters.push((&v.filter, None));
            if n > 0 {
                vs.push(right);
            }
            left = right;
        }
        x.paths.push((p.mode, vs, es));
    }
    Ok(x)
}

/// A choice of table, by its place among the graph's vertices or edges, and
/// for edges, whether it goes against the pattern's arrow.
type Pick = Vec<(usize, bool)>;

/// Every way to pick tables for the slots so that the links can hold.
fn picks(g: &Graph, x: &Expanded<'_>, tries: &mut usize) -> Result<Vec<Pick>, QueryError> {
    let mut out = Vec::new();
    let mut pick: Pick = Vec::new();
    search(g, x, &mut pick, &mut out, tries)?;
    Ok(out)
}

fn search(
    g: &Graph,
    x: &Expanded<'_>,
    pick: &mut Pick,
    out: &mut Vec<Pick>,
    tries: &mut usize,
) -> Result<(), QueryError> {
    *tries = tries.checked_sub(1).ok_or(QueryError::Range)?;
    let Some(slot) = x.slots.get(pick.len()) else {
        if out.len() >= MAX_BRANCHES {
            return Err(QueryError::Range);
        }
        out.push(pick.clone());
        return Ok(());
    };
    let tables = if slot.edge { &g.edges } else { &g.vertices };
    for (i, t) in tables.iter().enumerate() {
        let labels: Vec<&str> = t.labels.iter().map(|l| l.name.as_str()).collect();
        if !slot.labels.iter().all(|l| l.matches(&labels)) {
            continue;
        }
        for against in [false, true] {
            if against && !slot.edge {
                continue;
            }
            pick.push((i, against));
            if fits(g, x, pick) {
                search(g, x, pick, out, tries)?;
            }
            pick.pop();
        }
    }
    Ok(())
}

/// Whether the links whose slots are all picked can hold.
fn fits(g: &Graph, x: &Expanded<'_>, pick: &Pick) -> bool {
    let table = |s: usize| pick.get(s).copied();
    x.links.iter().all(|l| match *l {
        Link::Same(a, b) => match (table(a), table(b)) {
            (Some(a), Some(b)) => a.0 == b.0,
            _ => true,
        },
        Link::Edge(e, from, to, d) => {
            let (Some((e, against)), Some((from, _)), Some((to, _))) =
                (table(e), table(from), table(to))
            else {
                return true;
            };
            let ok = match d {
                Direction::Right => !against,
                Direction::Left => against,
                Direction::Any => true,
            };
            let Some((src, dst)) = g.edges.get(e).and_then(|e| e.ends.as_ref()) else {
                return false;
            };
            let (src, dst) = if against { (dst, src) } else { (src, dst) };
            let alias = |v: usize| g.vertices.get(v).map(|v| v.alias.as_str());
            ok && alias(from) == Some(src.vertex.as_str()) && alias(to) == Some(dst.vertex.as_str())
        }
    })
}

/// Lowers `GRAPH_TABLE` to a query.
pub(crate) fn lower(catalog: &Catalog, gt: &GraphTable) -> Result<Query, QueryError> {
    let g = catalog
        .graph(&gt.graph)
        .ok_or_else(|| QueryError::Unknown(gt.graph.name.clone()))?;
    for (i, (n, _)) in gt.columns.iter().enumerate() {
        if gt.columns.iter().take(i).any(|(m, _)| m == n) {
            return Err(QueryError::Ambiguous(n.clone()));
        }
    }
    let names: Vec<String> = gt.columns.iter().map(|(n, _)| n.clone()).collect();
    // How many times each quantified edge can match, in order.
    let ranges: Vec<(u32, u32)> = gt
        .paths
        .iter()
        .flat_map(|p| p.elements.iter())
        .filter_map(|e| e.edge)
        .filter(|(_, lo, hi)| (*lo, *hi) != (1, 1))
        .map(|(_, lo, hi)| (lo, hi))
        .collect();
    // Names of quantified edges mean each edge in turn, so only their own
    // filters can use them.
    let group: Vec<&str> = gt
        .paths
        .iter()
        .flat_map(|p| p.elements.iter())
        .filter(|e| e.edge.is_some_and(|(_, lo, hi)| (lo, hi) != (1, 1)))
        .filter_map(|e| e.name.as_deref())
        .collect();
    let mut counts: Vec<u32> = ranges.iter().map(|(lo, _)| *lo).collect();
    let mut branches = Vec::new();
    let mut tries = MAX_TRIES;
    loop {
        let x = expand(gt, &counts)?;
        for pick in picks(g, &x, &mut tries)? {
            if branches.len() >= MAX_BRANCHES {
                return Err(QueryError::Range);
            }
            branches.push(branch(g, gt, &x, &pick, &group)?);
        }
        // The next counts, as an odometer.
        let mut done = true;
        for (c, (lo, hi)) in counts.iter_mut().zip(&ranges) {
            if *c < *hi {
                *c = c.saturating_add(1);
                done = false;
                break;
            }
            *c = *lo;
        }
        if done {
            break;
        }
    }
    let mut branches = branches.into_iter();
    let Some(first) = branches.next() else {
        return Ok(Query(vec![Step::Values(names, Vec::new())]));
    };
    let mut steps = first.0;
    for b in branches {
        steps.push(Step::Union(Box::new(b)));
    }
    Ok(Query(steps))
}

/// The join for one pick of tables.
fn branch(
    g: &Graph,
    gt: &GraphTable,
    x: &Expanded<'_>,
    pick: &Pick,
    group: &[&str],
) -> Result<Query, QueryError> {
    let alias = |s: usize| format!("$g{s}");
    let element = |s: usize| -> Result<&ElementTable, QueryError> {
        let (i, _) = *pick.get(s).ok_or(QueryError::Corrupt)?;
        let slot = x.slots.get(s).ok_or(QueryError::Corrupt)?;
        let tables = if slot.edge { &g.edges } else { &g.vertices };
        tables.get(i).ok_or(QueryError::Corrupt)
    };
    // Whether two slots are one element: the same table and key.
    let same = |a: usize, b: usize| -> Result<Option<Expr>, QueryError> {
        let (ea, eb) = (element(a)?, element(b)?);
        if ea.table != eb.table || x.slots.get(a).map(|s| s.edge) != x.slots.get(b).map(|s| s.edge)
        {
            return Ok(None);
        }
        if a == b {
            return Ok(Some(Expr::Value(Value::Bool(true))));
        }
        let keys = ea
            .key
            .iter()
            .map(|k| eq(at(&alias(a), k), at(&alias(b), k)));
        Ok(Some(and(keys.collect())))
    };
    // Conditions on the slots, by the last slot each needs.
    let mut joins: Vec<Vec<Expr>> = x.slots.iter().map(|_| Vec::new()).collect();
    let mut filter = Vec::new();
    let mut add = |slots: &[usize], e: Expr, joins: &mut Vec<Vec<Expr>>| {
        if let Some(last) = slots.iter().max().and_then(|s| joins.get_mut(*s)) {
            last.push(e.clone());
        }
        filter.push(e);
    };
    for l in &x.links {
        match *l {
            Link::Same(a, b) => {
                let e = same(a, b)?.ok_or(QueryError::Corrupt)?;
                add(&[a, b], e, &mut joins);
            }
            Link::Edge(e, from, to, d) => {
                let (_, against) = *pick.get(e).ok_or(QueryError::Corrupt)?;
                let (src, dst) = element(e)?.ends.as_ref().ok_or(QueryError::Corrupt)?;
                let (vs, vd) = if against { (to, from) } else { (from, to) };
                for (end, v) in [(src, vs), (dst, vd)] {
                    for (c, r) in end.columns.iter().zip(&end.references) {
                        let cond = eq(at(&alias(e), c), at(&alias(v), r));
                        add(&[e, v], cond, &mut joins);
                    }
                }
                // An edge from a vertex to itself that goes either way is
                // matched once.
                if against
                    && d == Direction::Any
                    && let Some(s) = same(from, to)?
                {
                    add(&[from, to], not(s), &mut joins);
                }
            }
        }
    }
    // The paths' modes.
    for (mode, vs, es) in &x.paths {
        let distinct = |list: &[usize], skip_ends: bool| -> Result<Vec<Expr>, QueryError> {
            let mut out = Vec::new();
            for (i, a) in list.iter().enumerate() {
                for (j, b) in list.iter().enumerate().skip(i.saturating_add(1)) {
                    let ends = i == 0 && j.saturating_add(1) == list.len();
                    if skip_ends && ends {
                        continue;
                    }
                    if let Some(s) = same(*a, *b)? {
                        out.push(not(s));
                    }
                }
            }
            Ok(out)
        };
        let parts = match mode {
            PathMode::Walk => Vec::new(),
            PathMode::Trail => distinct(es, false)?,
            PathMode::Acyclic => distinct(vs, false)?,
            PathMode::Simple => distinct(vs, true)?,
        };
        filter.extend(parts);
    }
    // What the names mean.
    let property = |s: usize, p: &str| -> Result<Expr, QueryError> {
        let e = element(s)?;
        let found = e.labels.iter().flat_map(|l| l.properties.iter().flatten());
        if let Some((_, ex)) = found.into_iter().find(|(n, _)| n == p) {
            let a = alias(s);
            return map(ex, &mut |c| Ok(at(&a, c)));
        }
        // Another table of the graph has it.
        let all = g.vertices.iter().chain(&g.edges);
        let mut props =
            all.flat_map(|e| e.labels.iter().flat_map(|l| l.properties.iter().flatten()));
        if props.any(|(n, _)| n == p) {
            return Ok(Expr::Value(Value::Null));
        }
        Err(QueryError::Unknown(p.to_owned()))
    };
    let resolve = |e: &Expr, own: Option<(&str, usize)>, top: bool| {
        map(e, &mut |c| {
            let (var, p) = c
                .split_once('.')
                .ok_or_else(|| QueryError::Unknown(c.to_owned()))?;
            if let Some((n, s)) = own
                && n == var
            {
                return property(s, p);
            }
            if top && group.contains(&var) {
                return Err(QueryError::Shape);
            }
            match x.names.get(var) {
                Some(s) if !group.contains(&var) => property(*s, p),
                _ => Err(QueryError::Unknown(var.to_owned())),
            }
        })
    };
    for (f, own) in &x.filters {
        if **f != Expr::Value(Value::Bool(true)) {
            filter.push(resolve(f, *own, false)?);
        }
    }
    if gt.filter != Expr::Value(Value::Bool(true)) {
        filter.push(resolve(&gt.filter, None, true)?);
    }
    let columns: Vec<Named> = gt
        .columns
        .iter()
        .map(|(n, e)| Ok((n.clone(), resolve(e, None, true)?)))
        .collect::<Result<_, QueryError>>()?;
    // The rows: each slot's table, joined on what links it to those before.
    let mut steps = Vec::new();
    for (s, on) in joins.into_iter().enumerate() {
        let scan = Step::Scan(element(s)?.table.clone(), alias(s));
        steps.push(if s == 0 {
            scan
        } else {
            Step::Join(Join::Inner, Box::new(Query(vec![scan])), and(on))
        });
    }
    if steps.is_empty() {
        return Err(QueryError::Shape);
    }
    // The links again, with the rest: so the filter narrows each table
    // where the pattern fixes its keys.
    steps.push(Step::Filter(and(filter)));
    steps.push(Step::Project(columns));
    Ok(Query(steps))
}
