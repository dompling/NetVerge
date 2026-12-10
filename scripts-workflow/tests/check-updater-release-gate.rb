# frozen_string_literal: true

# Read the two pinned Git blobs as data. Never dispatch or execute their jobs.
require 'open3'
require 'yaml'

Workflow = '.github/workflows/autobuild.yml'
Candidate = '17150e01e65c1bbe328eef7c792dca8219389ccb'
Baseline = '4015f37eb3842e5c8fbe97804d4ece1ed8a062b1'
Builds = %w[autobuild-x86-windows-macos-linux autobuild-arm-linux autobuild-x86-arm-windows_webview2].freeze
Effects = (['update_tag', 'clean_old_assets'] + Builds + ['notify-telegram']).freeze
Plan = "needs.check_commit.outputs.should_run == 'true'"
GuardOk = "needs.check_updater_signing.result == 'success'"
TagOk = "needs.update_tag.result == 'success'"

class GateError < StandardError; end

def insist(value, label)
  raise GateError, label unless value
end

def git(*args)
  output, status = Open3.capture2('git', *args)
  insist(status.success?, "git #{args.first} failed")
  output
end

def load_workflow(revision, expected_blob)
  spec = "#{revision}:#{Workflow}"
  insist(git('rev-parse', spec).strip == expected_blob, 'unexpected workflow blob')
  YAML.safe_load(git('show', spec), permitted_classes: [], aliases: false).fetch('jobs')
end

def need(job) = Array(job['needs']).sort
def predicate(job)
  text = job['if']
  return nil if text.nil?
  match = text.match(/\A\$\{\{\s*(.*?)\s*\}\}\z/)
  insist(match, 'unexpected conditional syntax')
  match[1]
end

def validate!(jobs)
  insist(jobs.key?('check_updater_signing'), 'missing preflight')
  insist(jobs.keys.sort == (Effects + %w[check_commit check_updater_signing]).sort, 'unexpected job inventory')
  guard = jobs.fetch('check_updater_signing')
  insist(need(guard) == ['check_commit'] && predicate(guard) == Plan, 'guard plan condition')
  insist(guard['permissions'] == { 'contents' => 'read' }, 'guard must be read-only')
  steps = guard.fetch('steps').select { |step| step['run'].to_s.start_with?('bash ./scripts-workflow/check-updater-signing.sh ') }
  insist(steps.size == 1 && !steps.first.key?('continue-on-error') && !steps.first.key?('if') && !guard.key?('continue-on-error'), 'preflight invocation must be required')
  tag = jobs.fetch('update_tag')
  insist(need(tag) == %w[check_commit check_updater_signing], 'tag must need preflight')
  insist(predicate(tag) == "#{Plan} && #{GuardOk}", 'tag must require successful preflight')
  clean = jobs.fetch('clean_old_assets')
  insist(need(clean) == %w[check_commit update_tag] && predicate(clean) == "#{Plan} && #{TagOk}", 'cleanup must need successful tag')
  Builds.each do |id|
    insist(need(jobs.fetch(id)) == %w[check_commit update_tag] && predicate(jobs.fetch(id)) == Plan, "build tag edge: #{id}")
  end
  notify = jobs.fetch('notify-telegram')
  insist(need(notify) == (Builds + ['update_tag']).sort && predicate(notify).nil?, 'notification must depend on all builds')
end

# Limited truth model for the allowlisted conditions above, not an Actions engine.
# The default successful-needs condition applies to these jobs; status functions
# such as always() are deliberately rejected by validate! rather than evaluated.
def tag_and_descendants(jobs, should_run, guard_result)
  status = { 'check_commit' => 'success' }
  order = ['check_updater_signing', 'update_tag', 'clean_old_assets'] + Builds + ['notify-telegram']
  order.each do |id|
    job = jobs.fetch(id)
    ready = need(job).all? { |dep| status.fetch(dep) == 'success' }
    allowed = case predicate(job)
              when nil then true
              when Plan then should_run
              when "#{Plan} && #{GuardOk}" then should_run && status.fetch('check_updater_signing') == 'success'
              when "#{Plan} && #{TagOk}" then should_run && status.fetch('update_tag') == 'success'
              else raise GateError, 'unmodeled condition'
              end
    status[id] = if ready && allowed
                   id == 'check_updater_signing' ? guard_result : 'success'
                 else
                   'skipped'
                 end
  end
  Effects.select { |id| status.fetch(id) == 'success' }
end

def rejection(label, reason)
  begin
    yield
  rescue GateError => e
    insist(e.message == reason, "#{label}: rejected for an unexpected reason: #{e.message}")
    puts "PASS: #{label}"
    return
  end
  raise GateError, "#{label}: broken input was accepted"
end

candidate = load_workflow(Candidate, 'f025e8acd3b7c4a81c95429372632f3f4664436a')
baseline = load_workflow(Baseline, '050553371772eb48d3d2b872f0d472d59d1dab85')
validate!(candidate)
puts 'PASS: pinned candidate workflow and downstream edges'
rejection('actual pre-guard workflow rejected', 'missing preflight') { validate!(baseline) }
no_edge = candidate.merge('update_tag' => candidate.fetch('update_tag').merge('needs' => 'check_commit'))
rejection('removed tag dependency rejected', 'tag must need preflight') { validate!(no_edge) }
override = candidate.merge('update_tag' => candidate.fetch('update_tag').merge('if' => 'always()'))
rejection('unconditional tag rejected', 'unexpected conditional syntax') { validate!(override) }

[[false, 'success', []],
 [true, 'failure', []],
 [true, 'skipped', []],
 [true, 'cancelled', []],
 [true, 'success', Effects]].each do |should_run, guard_result, expected|
  actual = tag_and_descendants(candidate, should_run, guard_result)
  insist(actual == expected, "plan=#{should_run} guard=#{guard_result}: unexpected downstream eligibility")
  puts "PASS: plan=#{should_run} guard=#{guard_result} downstream=#{actual.size}"
end

puts 'Scope: preflight dependency and eligibility contract only; no release jobs were executed.'
puts 'Open release gate: public prerelease and live asset cleanup are eligible before all builds finish.'
