import { Space, Tag, Tooltip } from 'antd'
import type { SharedBehavior } from '../../pages/sharedAccessShared'
import { extractBehaviorFeatureTags } from './endpointBehaviorTagUtils'

// 表格行内多维终端行为与属性标签组件：全部采用浅色中性/信息色，避免非违规属性标红。
export function EndpointBehaviorTags({
  item,
  maxVisible = 3,
}: {
  item: SharedBehavior
  maxVisible?: number
}) {
  const { osAttributes, behaviorTags, totalScore } = extractBehaviorFeatureTags(item)
  if (osAttributes.length === 0 && behaviorTags.length === 0) return null

  const visibleFeatures = behaviorTags.slice(0, maxVisible)
  const hiddenFeatures = behaviorTags.slice(maxVisible)

  return (
    <div className="ps-behavior-tag-group">
      {osAttributes.length > 0 && (
        <Space wrap size={[4, 4]}>
          {osAttributes.slice(0, 3).map((os) => (
            <Tag key={os} className="ps-attr-tag">
              {os}
            </Tag>
          ))}
          {osAttributes.length > 3 && <Tag className="ps-attr-tag">+{osAttributes.length - 3} 系统</Tag>}
        </Space>
      )}
      {visibleFeatures.length > 0 && (
        <Space wrap size={[4, 4]}>
          {visibleFeatures.map((tag) => {
            const scoreShare =
              totalScore > 0 && typeof tag.score === 'number'
                ? Math.round((tag.score / totalScore) * 100)
                : undefined
            const tooltipTitle = [
              tag.fullLabel,
              typeof tag.score === 'number' ? `+${tag.score} 分` : '',
              scoreShare !== undefined ? `占当前评分 ${scoreShare}%` : '',
              tag.explanation || '',
            ]
              .filter(Boolean)
              .join(' · ')
            return (
              <Tooltip key={tag.key} title={tooltipTitle}>
                <Tag className="ps-feature-tag">
                  {tag.label}
                  {typeof tag.score === 'number' && (
                    <span className="ps-feature-tag-score">+{tag.score}</span>
                  )}
                </Tag>
              </Tooltip>
            )
          })}
          {hiddenFeatures.length > 0 && (
            <Tooltip
              title={hiddenFeatures
                .map((tag) =>
                  [tag.fullLabel, typeof tag.score === 'number' ? `+${tag.score}分` : '']
                    .filter(Boolean)
                    .join(' '),
                )
                .join('；')}
            >
              <Tag className="ps-attr-tag">+{hiddenFeatures.length} 项特征</Tag>
            </Tooltip>
          )}
        </Space>
      )}
    </div>
  )
}
